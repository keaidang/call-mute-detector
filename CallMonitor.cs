using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace CallMuteDetector;

public enum CallState
{
    Waiting,
    Unmuted,
    Muted,
    NetworkLost,
    Error
}

public enum ConnectionMode
{
    None,
    P2pDirect,
    Relay,
    RelayWithPunching,
    RelayWithP2pAlive,
    P2pPunching
}

public sealed record SessionSnapshot(
    AppKind App,
    CallState State,
    ConnectionMode Mode,
    ushort ActivePort,
    string RelayEndpoint,
    string PeerIp,
    double DownAudioPps,
    double DownCtrlPps,
    double UpPps,
    DateTime StateSinceUtc)
{
    public static SessionSnapshot Empty(AppKind app, DateTime nowUtc) =>
        new(app, CallState.Waiting, ConnectionMode.None, 0, string.Empty, string.Empty, 0, 0, 0, nowUtc);
}

public sealed record MonitorSnapshot(
    SessionSnapshot Qq,
    SessionSnapshot WeChat,
    AppKind PrimaryApp,
    CallState GlobalErrorState,
    string ErrorMessage)
{
    public bool BothActive => Qq.State != CallState.Waiting && WeChat.State != CallState.Waiting;

    public SessionSnapshot GetSelected(AppKind? preferred)
    {
        if (preferred == AppKind.QQ && Qq.State != CallState.Waiting)
        {
            return Qq;
        }
        if (preferred == AppKind.WeChat && WeChat.State != CallState.Waiting)
        {
            return WeChat;
        }
        if (PrimaryApp == AppKind.WeChat && WeChat.State != CallState.Waiting)
        {
            return WeChat;
        }
        if (PrimaryApp == AppKind.QQ && Qq.State != CallState.Waiting)
        {
            return Qq;
        }
        if (WeChat.State != CallState.Waiting)
        {
            return WeChat;
        }
        return Qq;
    }
}

public sealed record LogEntry(DateTime TimestampLocal, string Message);

public sealed class CallMonitor : IDisposable
{
    private const string WinDivertFilter =
        "udp and !loopback and udp.DstPort != 5353 and udp.SrcPort != 5353 and udp.DstPort != 1900 and udp.SrcPort != 1900 and udp.DstPort != 3389 and udp.SrcPort != 3389";

    private static readonly HashSet<ushort> RelayPorts = new()
    {
        8000, 8001, 8080, 8081, 8800, 8801, 4000, 4001, 443, 8443, 14000, 14001, 16000, 16001, 16285
    };

    private readonly object _sync = new();
    private readonly AppSession _qqSession = new(AppKind.QQ);
    private readonly AppSession _wxSession = new(AppKind.WeChat);

    private Dictionary<ushort, AppKind> _watchedPorts = new();
    private AppKind _primaryApp = AppKind.Unknown;
    private CallState _globalErrorState = CallState.Waiting;
    private string _errorMessage = string.Empty;

    private volatile bool _stopRequested;
    private IntPtr _divertHandle = IntPtr.Zero;
    private Thread? _captureThread;
    private Thread? _portRefreshThread;
    private Thread? _evalThread;

    public event Action<MonitorSnapshot>? SnapshotUpdated;
    public event Action<LogEntry>? LogEmitted;

    public CallMonitor(bool startLiveCapture = true)
    {
        if (startLiveCapture)
        {
            Start();
        }
    }

    public MonitorSnapshot GetSnapshot()
    {
        lock (_sync)
        {
            return BuildSnapshotLocked(DateTime.UtcNow);
        }
    }

    public void UpdateWatchedPorts(Dictionary<ushort, AppKind> ports)
    {
        lock (_sync)
        {
            _watchedPorts = new Dictionary<ushort, AppKind>(ports);
        }
    }

    public void UpdateWatchedPorts(HashSet<ushort> ports, AppKind kind = AppKind.QQ)
    {
        var dict = new Dictionary<ushort, AppKind>();
        foreach (var p in ports)
        {
            dict[p] = kind;
        }
        UpdateWatchedPorts(dict);
    }

    private void Start()
    {
        if (!NativeMethods.EnsureWinDivertReady(out string extractErr))
        {
            lock (_sync)
            {
                _globalErrorState = CallState.Error;
                _errorMessage = extractErr;
            }
            EmitLog(extractErr);
            return;
        }

        _watchedPorts = NativeMethods.GetWatchedUdpPorts();

        _divertHandle = NativeMethods.WinDivertOpen(
            WinDivertFilter,
            NativeMethods.WINDIVERT_LAYER_NETWORK,
            0,
            NativeMethods.WINDIVERT_FLAG_SNIFF);

        if (NativeMethods.IsInvalidHandle(_divertHandle))
        {
            int err = Marshal.GetLastWin32Error();
            _divertHandle = IntPtr.Zero;
            lock (_sync)
            {
                _globalErrorState = CallState.Error;
                _errorMessage = err switch
                {
                    5 => "权限不足（WinDivert 需要以管理员身份运行）",
                    2 or 3 => "未找到 WinDivert64.sys 驱动文件",
                    577 => "WinDivert 驱动签名验证失败",
                    1275 => "驱动被系统策略阻止加载",
                    _ => $"WinDivert 启动失败 (错误码 {err})"
                };
            }
            EmitLog(_errorMessage);
            return;
        }

        EmitLog("WinDivert 被动监听已启动，正在等待 QQ / 微信通话...");

        _captureThread = new Thread(CaptureLoop) { IsBackground = true, Name = "WinDivertCapture" };
        _portRefreshThread = new Thread(PortRefreshLoop) { IsBackground = true, Name = "WatchedPortRefresh" };
        _evalThread = new Thread(EvalLoop) { IsBackground = true, Name = "StateEval" };

        _captureThread.Start();
        _portRefreshThread.Start();
        _evalThread.Start();
    }

    private void PortRefreshLoop()
    {
        while (!_stopRequested)
        {
            try
            {
                var ports = NativeMethods.GetWatchedUdpPorts();
                UpdateWatchedPorts(ports);
            }
            catch
            {
                // Keep previous port set on transient error.
            }

            Thread.Sleep(1200);
        }
    }

    private void EvalLoop()
    {
        while (!_stopRequested)
        {
            Thread.Sleep(250);
            if (_stopRequested)
            {
                break;
            }

            var snapshot = EvaluateState(DateTime.UtcNow);
            SnapshotUpdated?.Invoke(snapshot);
        }
    }

    private void CaptureLoop()
    {
        var packetBuf = new byte[65535];
        var addrBuf = new byte[80];

        while (!_stopRequested)
        {
            IntPtr handle = _divertHandle;
            if (handle == IntPtr.Zero)
            {
                break;
            }

            if (!NativeMethods.WinDivertRecv(handle, packetBuf, (uint)packetBuf.Length, out uint recvLen, addrBuf))
            {
                if (_stopRequested)
                {
                    break;
                }

                int err = Marshal.GetLastWin32Error();
                if (err == 995 || err == 6)
                {
                    break;
                }

                Thread.Sleep(20);
                continue;
            }

            if (recvLen == 0 || recvLen > packetBuf.Length)
            {
                continue;
            }

            // WINDIVERT_ADDRESS offset 10: bit 0 = Sniffed, bit 1 = Outbound
            bool isOutbound = (addrBuf[10] & 0x02) != 0;
            var span = new ReadOnlySpan<byte>(packetBuf, 0, (int)recvLen);

            if (TryParseUdpPacket(span, out string srcIp, out ushort srcPort, out string dstIp, out ushort dstPort, out ReadOnlySpan<byte> payload))
            {
                ProcessPacket(isOutbound, srcIp, srcPort, dstIp, dstPort, payload, DateTime.UtcNow);
            }
        }
    }

    public static bool TryParseUdpPacket(
        ReadOnlySpan<byte> pkt,
        out string srcIp,
        out ushort srcPort,
        out string dstIp,
        out ushort dstPort,
        out ReadOnlySpan<byte> payload)
    {
        srcIp = string.Empty;
        dstIp = string.Empty;
        srcPort = 0;
        dstPort = 0;
        payload = ReadOnlySpan<byte>.Empty;

        if (pkt.Length < 20)
        {
            return false;
        }

        int version = pkt[0] >> 4;
        int udpOffset;

        if (version == 4)
        {
            int ihl = (pkt[0] & 0x0F) * 4;
            if (ihl < 20 || pkt.Length < ihl + 8)
            {
                return false;
            }

            if (pkt[9] != 17)
            {
                return false;
            }

            srcIp = new IPAddress(pkt.Slice(12, 4)).ToString();
            dstIp = new IPAddress(pkt.Slice(16, 4)).ToString();
            udpOffset = ihl;
        }
        else if (version == 6)
        {
            if (pkt.Length < 48 || pkt[6] != 17)
            {
                return false;
            }

            srcIp = new IPAddress(pkt.Slice(8, 16)).ToString();
            dstIp = new IPAddress(pkt.Slice(24, 16)).ToString();
            udpOffset = 40;
        }
        else
        {
            return false;
        }

        srcPort = (ushort)((pkt[udpOffset] << 8) | pkt[udpOffset + 1]);
        dstPort = (ushort)((pkt[udpOffset + 2] << 8) | pkt[udpOffset + 3]);
        int payloadOffset = udpOffset + 8;
        if (payloadOffset > pkt.Length)
        {
            return false;
        }

        payload = pkt.Slice(payloadOffset);
        return true;
    }

    public static bool IsRelayPort(ushort port) =>
        RelayPorts.Contains(port) || (port > 0 && port <= 20000 && (port % 100 == 0 || port % 100 == 1));

    public static bool IsP2pProbe(ReadOnlySpan<byte> payload)
    {
        if (payload.Length >= 16 && payload[0] == 0x02 && payload[^1] == 0x03)
        {
            return true;
        }

        if (payload.Length >= 20 &&
            payload[4] == 0x21 &&
            payload[5] == 0x12 &&
            payload[6] == 0xA4 &&
            payload[7] == 0x42)
        {
            return true;
        }

        return false;
    }

    public static bool IsWeChatP2pProbe(ReadOnlySpan<byte> payload) =>
        payload.Length >= 16 && payload[0] == 0xA3;

    public static bool IsWeChatP2pMediaOrKeepalive(ReadOnlySpan<byte> payload) =>
        payload.Length >= 16 && (payload[0] == 0xA4 || payload[0] == 0xA0);

    public static bool IsWeChatMuteSignal(ReadOnlySpan<byte> payload) =>
        payload.Length >= 35 && payload.Length <= 55 && payload[0] == 0x96 && payload[14] == 0x70;

    public static bool IsWeChatRelayAudio(ReadOnlySpan<byte> payload) =>
        payload.Length >= 20 && payload[0] == 0x98;

    public static bool IsWeChatRelayControl(ReadOnlySpan<byte> payload) =>
        payload.Length >= 8 && (payload[0] == 0x96 || payload[0] == 0xD5);

    public static bool IsPublicIp(string ipStr)
    {
        if (!IPAddress.TryParse(ipStr, out var ip))
        {
            return false;
        }

        if (IPAddress.IsLoopback(ip))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0 || b[0] == 10 || b[0] == 127)
            {
                return false;
            }
            if (b[0] == 192 && b[1] == 168)
            {
                return false;
            }
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            {
                return false;
            }
            if (b[0] == 169 && b[1] == 254)
            {
                return false;
            }
            if (b[0] >= 224)
            {
                return false;
            }
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal)
            {
                return false;
            }
            byte[] b = ip.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC)
            {
                return false;
            }
            return true;
        }

        return false;
    }

    private enum PacketKind
    {
        Audio0x01,
        Ctrl,
        WeChatAudio,
        WeChatMuteSig,
        Other
    }

    private static PacketKind ClassifyQqPayload(ReadOnlySpan<byte> payload)
    {
        if (payload.Length >= 4 && payload[0] == 0x5B)
        {
            if (payload[3] == 0x01)
            {
                return PacketKind.Audio0x01;
            }
            if (payload[3] == 0x0E)
            {
                return PacketKind.Ctrl;
            }
        }

        if (payload.Length >= 4 && payload[0] == 0x28 && payload[1] == 0x00)
        {
            return PacketKind.Ctrl;
        }

        return PacketKind.Other;
    }

    private static PacketKind ClassifyWeChatPayload(ReadOnlySpan<byte> payload)
    {
        if (IsWeChatMuteSignal(payload))
        {
            return PacketKind.WeChatMuteSig;
        }

        if (IsWeChatRelayAudio(payload) || (payload.Length >= 16 && payload[0] == 0xA4))
        {
            return PacketKind.WeChatAudio;
        }

        if (IsWeChatRelayControl(payload) || (payload.Length >= 16 && payload[0] == 0xA0))
        {
            return PacketKind.Ctrl;
        }

        return PacketKind.Other;
    }

    public void ProcessPacket(
        bool isOutbound,
        string srcIp,
        ushort srcPort,
        string dstIp,
        ushort dstPort,
        ReadOnlySpan<byte> payload,
        DateTime nowUtc)
    {
        ushort localPort = isOutbound ? srcPort : dstPort;
        string remoteIp = isOutbound ? dstIp : srcIp;
        ushort remotePort = isOutbound ? dstPort : srcPort;

        var pendingLogs = new List<string>();

        lock (_sync)
        {
            if (!_watchedPorts.TryGetValue(localPort, out AppKind app) || app == AppKind.Unknown)
            {
                return;
            }

            var session = app == AppKind.WeChat ? _wxSession : _qqSession;
            session.ProcessPacket(localPort, isOutbound, remoteIp, remotePort, payload, nowUtc, pendingLogs);
        }

        foreach (var msg in pendingLogs)
        {
            EmitLog(msg);
        }
    }

    public MonitorSnapshot EvaluateState(DateTime nowUtc)
    {
        var pendingLogs = new List<string>();
        MonitorSnapshot snapshot;

        lock (_sync)
        {
            if (_globalErrorState == CallState.Error)
            {
                return BuildSnapshotLocked(nowUtc);
            }

            _qqSession.Evaluate(_watchedPorts, nowUtc, pendingLogs);
            _wxSession.Evaluate(_watchedPorts, nowUtc, pendingLogs);

            bool qqActive = _qqSession.State != CallState.Waiting;
            bool wxActive = _wxSession.State != CallState.Waiting;

            if (qqActive && !wxActive)
            {
                _primaryApp = AppKind.QQ;
            }
            else if (wxActive && !qqActive)
            {
                _primaryApp = AppKind.WeChat;
            }
            else if (!qqActive && !wxActive)
            {
                _primaryApp = AppKind.Unknown;
            }
            else if (_primaryApp == AppKind.Unknown)
            {
                _primaryApp = AppKind.WeChat;
            }

            snapshot = BuildSnapshotLocked(nowUtc);
        }

        foreach (var msg in pendingLogs)
        {
            if (!string.IsNullOrEmpty(msg))
            {
                EmitLog(msg);
            }
        }

        return snapshot;
    }

    private MonitorSnapshot BuildSnapshotLocked(DateTime nowUtc)
    {
        return new MonitorSnapshot(
            _qqSession.BuildSnapshot(nowUtc),
            _wxSession.BuildSnapshot(nowUtc),
            _primaryApp,
            _globalErrorState,
            _errorMessage);
    }

    private void EmitLog(string msg)
    {
        LogEmitted?.Invoke(new LogEntry(DateTime.Now, msg));
    }

    public void Dispose()
    {
        _stopRequested = true;
        IntPtr handle = _divertHandle;
        if (handle != IntPtr.Zero)
        {
            try
            {
                NativeMethods.WinDivertShutdown(handle, NativeMethods.WINDIVERT_SHUTDOWN_BOTH);
                NativeMethods.WinDivertClose(handle);
            }
            catch
            {
                // Ignore cleanup exceptions on shutdown.
            }
            _divertHandle = IntPtr.Zero;
        }

        _captureThread?.Join(1000);
        _portRefreshThread?.Join(500);
        _evalThread?.Join(500);
    }

    private sealed class AppSession
    {
        private readonly AppKind _app;
        private readonly string _tag;
        private readonly Dictionary<ushort, PortTraffic> _ports = new();

        private ushort _activePort;
        private bool _seen5b;
        private DateTime? _callStartUtc;
        private DateTime? _lastAudioUtc;
        private DateTime _lastAnyMediaUtc = DateTime.MinValue;

        private string _probePeerIp = string.Empty;
        private ushort _probePeerPort;
        private DateTime _lastP2pProbeOutUtc = DateTime.MinValue;
        private DateTime _lastP2pProbeInUtc = DateTime.MinValue;
        private string _stickyRelayEndpoint = string.Empty;
        private string _lastLoggedRelayEndpoint = string.Empty;

        public CallState State { get; private set; } = CallState.Waiting;
        public ConnectionMode Mode { get; private set; } = ConnectionMode.None;
        public DateTime StateSinceUtc { get; private set; } = DateTime.UtcNow;

        public AppSession(AppKind app)
        {
            _app = app;
            _tag = app == AppKind.WeChat ? "[微信]" : "[QQ]";
        }

        public void ProcessPacket(
            ushort localPort,
            bool isOutbound,
            string remoteIp,
            ushort remotePort,
            ReadOnlySpan<byte> payload,
            DateTime nowUtc,
            List<string> pendingLogs)
        {
            bool is5b = false;
            bool isServer28 = false;
            bool isWeChatRelay = false;
            bool isP2pCandidate;
            PacketKind kind;

            if (_app == AppKind.WeChat)
            {
                kind = ClassifyWeChatPayload(payload);
                isWeChatRelay = payload.Length >= 8 && (payload[0] == 0x98 || payload[0] == 0x96 || payload[0] == 0xD5);
                isP2pCandidate = !isWeChatRelay && (IsWeChatP2pProbe(payload) || IsWeChatP2pMediaOrKeepalive(payload));
            }
            else
            {
                kind = ClassifyQqPayload(payload);
                is5b = payload.Length >= 4 && payload[0] == 0x5B;
                isServer28 = payload.Length >= 4 && payload[0] == 0x28 && payload[1] == 0x00;
                isP2pCandidate = IsP2pProbe(payload);
            }

            if (isP2pCandidate && remotePort > 1024 && !IsRelayPort(remotePort) && IsPublicIp(remoteIp))
            {
                if (_probePeerIp != remoteIp)
                {
                    _probePeerIp = remoteIp;
                    _probePeerPort = 0;
                    pendingLogs.Add($"{_tag} P2P 对端公网 IP: {remoteIp}");
                }

                if (isOutbound)
                {
                    _lastP2pProbeOutUtc = nowUtc;
                }
                else
                {
                    _lastP2pProbeInUtc = nowUtc;
                    if (_probePeerPort != remotePort)
                    {
                        _probePeerPort = remotePort;
                        pendingLogs.Add($"{_tag} P2P 通道回包: {remoteIp}:{remotePort}");
                    }
                }
            }

            if (!_ports.TryGetValue(localPort, out var pt))
            {
                pt = new PortTraffic(localPort);
                _ports[localPort] = pt;
            }

            pt.AddPacket(nowUtc, isOutbound, remoteIp, remotePort, kind, payload.Length, is5b, isServer28, isWeChatRelay);
        }

        public void Evaluate(Dictionary<ushort, AppKind> watchedPorts, DateTime nowUtc, List<string> pendingLogs)
        {
            var toRemove = new List<ushort>();
            foreach (var kv in _ports)
            {
                kv.Value.Prune(nowUtc, 5.0);
                if (kv.Value.TotalCount == 0 && kv.Key != _activePort)
                {
                    toRemove.Add(kv.Key);
                }
            }
            foreach (var p in toRemove)
            {
                _ports.Remove(p);
            }

            PortTraffic? active = null;
            if (_activePort != 0 && _ports.TryGetValue(_activePort, out var existing))
            {
                var st = existing.GetStats(nowUtc);
                if (st.Total5s > 0 && (st.DownTotal3s > 0 || st.UpTotal3s >= 8))
                {
                    active = existing;
                }
            }

            PortTraffic? best = null;
            int bestScore = 0;
            foreach (var kv in _ports)
            {
                if (!watchedPorts.TryGetValue(kv.Key, out AppKind portApp) || portApp != _app)
                {
                    continue;
                }

                var st = kv.Value.GetStats(nowUtc);
                if (st.DownTotal3s > 0 && st.Total3s >= 8)
                {
                    int score = st.DownTotal3s * 10 + st.Total3s + (kv.Value.SeenWeChatRelay ? 500000 : 0);
                    if (score > bestScore)
                    {
                        bestScore = score;
                        best = kv.Value;
                    }
                }
            }

            if (active == null && best != null)
            {
                active = best;
            }
            else if (active != null && _app == AppKind.WeChat && !active.SeenWeChatRelay && best != null && best.SeenWeChatRelay)
            {
                active = best;
            }

            if (active != null)
            {
                if (_activePort != active.LocalPort)
                {
                    bool sameCallUpgrade = _activePort != 0;
                    _activePort = active.LocalPort;
                    if (!sameCallUpgrade)
                    {
                        _callStartUtc = nowUtc;
                        _lastAudioUtc = null;
                    }
                    _seen5b = active.Seen5b;
                    pendingLogs.Add($"{_tag} 检测到通话流（端口 {active.LocalPort}）");
                }
            }
            else
            {
                _activePort = 0;
            }

            bool p2pAlive = (nowUtc - _lastP2pProbeInUtc).TotalSeconds <= 5.0;
            bool recentProbeOut = (nowUtc - _lastP2pProbeOutUtc).TotalSeconds <= 4.0;

            CallState nextState = State;
            ConnectionMode nextMode = Mode;

            if (active == null)
            {
                nextState = CallState.Waiting;
                nextMode = (recentProbeOut || p2pAlive) ? ConnectionMode.P2pPunching : ConnectionMode.None;

                if (_lastAnyMediaUtc != DateTime.MinValue && (nowUtc - _lastAnyMediaUtc).TotalSeconds > 10.0)
                {
                    _probePeerIp = string.Empty;
                    _probePeerPort = 0;
                    _stickyRelayEndpoint = string.Empty;
                    _lastLoggedRelayEndpoint = string.Empty;
                    _seen5b = false;
                    _callStartUtc = null;
                    _lastAudioUtc = null;
                    _lastAnyMediaUtc = DateTime.MinValue;
                }
            }
            else
            {
                _lastAnyMediaUtc = nowUtc;
                var stats = active.GetStats(nowUtc);
                if (active.Seen5b)
                {
                    _seen5b = true;
                }

                bool wxLengthsLocked = stats.WxAudioTotal2s >= 16 && stats.WxDistinctAudioLens2s <= 4 && stats.WxMaxAudioLen2s <= 112;
                if (_app == AppKind.WeChat)
                {
                    if (!wxLengthsLocked && stats.WxAudioTotal2s > 0)
                    {
                        _lastAudioUtc = stats.LastWxAudioUtc ?? nowUtc;
                    }
                }
                else if (stats.DownAudio2s > 0)
                {
                    _lastAudioUtc = stats.LastAudioUtc ?? nowUtc;
                }

                bool isRelayEndpoint = stats.RemotePort > 0
                    && (IsRelayPort(stats.RemotePort) || active.SeenServer28 || active.SeenWeChatRelay)
                    && stats.RemoteIp != _probePeerIp;

                if (stats.RemotePort > 0)
                {
                    string ep = $"{stats.RemoteIp}:{stats.RemotePort}";
                    if (isRelayEndpoint)
                    {
                        _stickyRelayEndpoint = ep;
                        if (_lastLoggedRelayEndpoint != ep)
                        {
                            _lastLoggedRelayEndpoint = ep;
                            pendingLogs.Add($"{_tag} 中转节点: {ep}");
                        }

                        nextMode = p2pAlive
                            ? ConnectionMode.RelayWithP2pAlive
                            : recentProbeOut
                                ? ConnectionMode.RelayWithPunching
                                : ConnectionMode.Relay;
                    }
                    else if (stats.DownTotal3s > 0 && stats.UpTotal3s > 0 && stats.RemotePort > 1024)
                    {
                        nextMode = ConnectionMode.P2pDirect;
                        _stickyRelayEndpoint = string.Empty;
                    }
                    else
                    {
                        nextMode = p2pAlive
                            ? ConnectionMode.RelayWithP2pAlive
                            : recentProbeOut
                                ? ConnectionMode.RelayWithPunching
                                : ConnectionMode.Relay;
                    }
                }

                double secsSinceAudio = (nowUtc - (_lastAudioUtc ?? _callStartUtc ?? nowUtc)).TotalSeconds;

                if (_app == AppKind.WeChat)
                {
                    if (stats.DownTotal3s == 0 && stats.UpTotal2s > 0)
                    {
                        nextState = CallState.NetworkLost;
                    }
                    else if ((stats.WxMuteSig2s >= 2 && (wxLengthsLocked || stats.WxAudioTotal2s == 0))
                        || (stats.WxMuteSig2s >= 3 && stats.WxDistinctAudioLens2s <= 5))
                    {
                        nextState = CallState.Muted;
                    }
                    else if (stats.WxDistinctAudioLens2s >= 6 && stats.WxMaxAudioLen2s > 115)
                    {
                        nextState = CallState.Unmuted;
                    }
                    else if (stats.WxMuteSig2s == 0 && stats.WxAudioTotal2s >= 10)
                    {
                        nextState = CallState.Unmuted;
                    }
                    else if (!active.SeenWeChatRelay && wxLengthsLocked && secsSinceAudio >= 4.0)
                    {
                        nextState = CallState.Muted;
                    }
                }
                else if (_seen5b)
                {
                    if (stats.DownAudio2s >= 4)
                    {
                        nextState = CallState.Unmuted;
                    }
                    else if (stats.DownTotal3s == 0 && stats.UpTotal2s > 0)
                    {
                        nextState = CallState.NetworkLost;
                    }
                    else if (stats.DownAudio2s == 0 && secsSinceAudio >= 1.5 && stats.DownCtrl3s > 0)
                    {
                        nextState = CallState.Muted;
                    }
                    else if (State == CallState.Waiting && stats.DownCtrl3s > 0 && secsSinceAudio >= 1.5)
                    {
                        nextState = CallState.Muted;
                    }
                }
                else
                {
                    if (stats.DownTotal2s >= 24)
                    {
                        nextState = CallState.Unmuted;
                    }
                    else if (stats.DownTotal3s == 0 && stats.UpTotal2s > 0)
                    {
                        nextState = CallState.NetworkLost;
                    }
                    else if (stats.DownTotal3s > 0 && stats.DownTotal2s <= 14 && stats.UpTotal2s >= 20)
                    {
                        nextState = CallState.Muted;
                    }
                }
            }

            if (nextMode != Mode)
            {
                Mode = nextMode;
                pendingLogs.Add(nextMode switch
                {
                    ConnectionMode.P2pDirect => $"{_tag} 模式: P2P 直连 ({active?.GetStats(nowUtc).RemoteIp}:{active?.GetStats(nowUtc).RemotePort})",
                    ConnectionMode.RelayWithP2pAlive => $"{_tag} 模式: 中转 + P2P已通 ({FormatProbePeer()})",
                    ConnectionMode.RelayWithPunching => $"{_tag} 模式: 中转 + 打洞中",
                    ConnectionMode.Relay => $"{_tag} 模式: 服务器中转 ({_stickyRelayEndpoint})",
                    ConnectionMode.P2pPunching => $"{_tag} 正在 P2P 打洞 ({FormatProbePeer()})",
                    _ => $"{_tag} 连接已断开"
                });
            }

            if (nextState != State)
            {
                State = nextState;
                StateSinceUtc = nowUtc;
                pendingLogs.Add(nextState switch
                {
                    CallState.Unmuted => $"{_tag} 对方开麦中",
                    CallState.Muted => $"{_tag} ⚠️ 检测到对方已闭麦",
                    CallState.NetworkLost => $"{_tag} ⚠️ 下行中断（网络异常）",
                    CallState.Waiting => $"{_tag} 通话已结束",
                    _ => string.Empty
                });
            }
        }

        public SessionSnapshot BuildSnapshot(DateTime nowUtc)
        {
            double downAudioPps = 0;
            double downCtrlPps = 0;
            double upPps = 0;
            string relayEp = _stickyRelayEndpoint;
            string peerIp = FormatProbePeer();

            if (_activePort != 0 && _ports.TryGetValue(_activePort, out var pt))
            {
                var st = pt.GetStats(nowUtc);
                if (_app == AppKind.WeChat)
                {
                    bool wxLengthsLocked = st.WxAudioTotal2s >= 16 && st.WxDistinctAudioLens2s <= 4 && st.WxMaxAudioLen2s <= 112;
                    downAudioPps = wxLengthsLocked ? 0 : Math.Round(st.WxAudioTotal2s / 2.0, 1);
                    downCtrlPps = Math.Round((st.DownCtrl2s + st.WxMuteSig2s) / 2.0, 1);
                }
                else
                {
                    downAudioPps = Math.Round(st.DownAudio2s / 2.0, 1);
                    downCtrlPps = Math.Round(st.DownCtrl2s / 2.0, 1);
                }
                upPps = Math.Round(st.UpTotal2s / 2.0, 1);

                if (Mode == ConnectionMode.P2pDirect && !string.IsNullOrEmpty(st.RemoteIp))
                {
                    peerIp = $"{st.RemoteIp}:{st.RemotePort}";
                    relayEp = string.Empty;
                }
                else if (st.RemotePort > 0 && (IsRelayPort(st.RemotePort) || pt.SeenServer28 || pt.SeenWeChatRelay))
                {
                    relayEp = $"{st.RemoteIp}:{st.RemotePort}";
                }
            }

            return new SessionSnapshot(
                _app,
                State,
                Mode,
                _activePort,
                relayEp,
                peerIp,
                downAudioPps,
                downCtrlPps,
                upPps,
                StateSinceUtc);
        }

        private string FormatProbePeer() =>
            _probePeerPort > 0 && !string.IsNullOrEmpty(_probePeerIp)
                ? $"{_probePeerIp}:{_probePeerPort}"
                : _probePeerIp;
    }

    private sealed class PortTraffic
    {
        private readonly Queue<PacketEvent> _events = new();
        private readonly Dictionary<(string Ip, ushort Port), int> _remoteCounts = new();

        public ushort LocalPort { get; }
        public bool Seen5b { get; private set; }
        public bool SeenServer28 { get; private set; }
        public bool SeenWeChatRelay { get; private set; }
        public int TotalCount => _events.Count;

        public PortTraffic(ushort localPort)
        {
            LocalPort = localPort;
        }

        public void AddPacket(DateTime ts, bool isOutbound, string remoteIp, ushort remotePort, PacketKind kind, int payloadLen, bool is5b, bool isServer28, bool isWeChatRelay)
        {
            if (is5b)
            {
                Seen5b = true;
            }
            if (isServer28)
            {
                SeenServer28 = true;
            }
            if (isWeChatRelay)
            {
                SeenWeChatRelay = true;
            }

            _events.Enqueue(new PacketEvent(ts, isOutbound, remoteIp, remotePort, kind, payloadLen));
            var key = (remoteIp, remotePort);
            _remoteCounts[key] = _remoteCounts.TryGetValue(key, out int c) ? c + 1 : 1;
        }

        public void Prune(DateTime nowUtc, double windowSeconds)
        {
            while (_events.Count > 0 && (nowUtc - _events.Peek().Timestamp).TotalSeconds > windowSeconds)
            {
                var old = _events.Dequeue();
                var key = (old.RemoteIp, old.RemotePort);
                if (_remoteCounts.TryGetValue(key, out int c))
                {
                    if (c <= 1)
                    {
                        _remoteCounts.Remove(key);
                    }
                    else
                    {
                        _remoteCounts[key] = c - 1;
                    }
                }
            }
        }

        public PortStats GetStats(DateTime nowUtc)
        {
            int downAudio2s = 0;
            int downCtrl2s = 0;
            int downTotal2s = 0;
            int downCtrl3s = 0;
            int downTotal3s = 0;
            int upTotal2s = 0;
            int upTotal3s = 0;
            int total3s = 0;
            int total5s = 0;
            int wxAudioTotal2s = 0;
            int wxMaxAudioLen2s = 0;
            int wxMuteSig2s = 0;
            var wxDistinctLens = new HashSet<int>();
            DateTime? lastAudioUtc = null;
            DateTime? lastWxAudioUtc = null;

            foreach (var ev in _events)
            {
                double age = (nowUtc - ev.Timestamp).TotalSeconds;
                if (age > 5.0)
                {
                    continue;
                }

                total5s++;
                if (age <= 3.0)
                {
                    total3s++;
                    if (ev.IsOutbound)
                    {
                        upTotal3s++;
                    }
                    else
                    {
                        downTotal3s++;
                        if (ev.Kind == PacketKind.Ctrl)
                        {
                            downCtrl3s++;
                        }
                    }
                }

                if (age <= 2.0)
                {
                    if (ev.IsOutbound)
                    {
                        upTotal2s++;
                    }
                    else
                    {
                        downTotal2s++;
                        switch (ev.Kind)
                        {
                            case PacketKind.Audio0x01:
                                downAudio2s++;
                                lastAudioUtc = ev.Timestamp;
                                break;
                            case PacketKind.Ctrl:
                                downCtrl2s++;
                                break;
                            case PacketKind.WeChatAudio:
                                wxAudioTotal2s++;
                                wxDistinctLens.Add(ev.PayloadLen);
                                if (ev.PayloadLen > wxMaxAudioLen2s)
                                {
                                    wxMaxAudioLen2s = ev.PayloadLen;
                                }
                                lastWxAudioUtc = ev.Timestamp;
                                break;
                            case PacketKind.WeChatMuteSig:
                                wxMuteSig2s++;
                                break;
                        }
                    }
                }
            }

            string bestIp = string.Empty;
            ushort bestPort = 0;
            int bestCount = 0;
            foreach (var kv in _remoteCounts)
            {
                if (kv.Value > bestCount)
                {
                    bestCount = kv.Value;
                    bestIp = kv.Key.Ip;
                    bestPort = kv.Key.Port;
                }
            }

            return new PortStats(
                downAudio2s,
                downCtrl2s,
                downTotal2s,
                downCtrl3s,
                downTotal3s,
                upTotal2s,
                upTotal3s,
                total3s,
                total5s,
                wxAudioTotal2s,
                wxDistinctLens.Count,
                wxMaxAudioLen2s,
                wxMuteSig2s,
                lastAudioUtc,
                lastWxAudioUtc,
                bestIp,
                bestPort);
        }
    }

    private readonly record struct PacketEvent(
        DateTime Timestamp,
        bool IsOutbound,
        string RemoteIp,
        ushort RemotePort,
        PacketKind Kind,
        int PayloadLen);

    private readonly record struct PortStats(
        int DownAudio2s,
        int DownCtrl2s,
        int DownTotal2s,
        int DownCtrl3s,
        int DownTotal3s,
        int UpTotal2s,
        int UpTotal3s,
        int Total3s,
        int Total5s,
        int WxAudioTotal2s,
        int WxDistinctAudioLens2s,
        int WxMaxAudioLen2s,
        int WxMuteSig2s,
        DateTime? LastAudioUtc,
        DateTime? LastWxAudioUtc,
        string RemoteIp,
        ushort RemotePort);
}
