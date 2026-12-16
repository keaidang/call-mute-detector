using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace QQMuteDetector;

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

public sealed record MonitorSnapshot(
    CallState State,
    ConnectionMode Mode,
    ushort ActivePort,
    string RelayEndpoint,
    string PeerIp,
    double DownAudioPps,
    double DownCtrlPps,
    double UpPps,
    DateTime StateSinceUtc,
    string ErrorMessage);

public sealed record LogEntry(DateTime TimestampLocal, string Message);

public sealed class CallMonitor : IDisposable
{
    private const string WinDivertFilter =
        "udp and !loopback and udp.DstPort != 5353 and udp.SrcPort != 5353 and udp.DstPort != 1900 and udp.SrcPort != 1900 and udp.DstPort != 3389 and udp.SrcPort != 3389";

    private static readonly HashSet<ushort> RelayPorts = new()
    {
        8000, 8001, 8080, 8081, 8800, 8801, 4000, 4001, 443, 8443, 14000, 14001, 16000, 16001
    };
    private static readonly string[] TargetProcesses = { "QQ", "QQEX" };

    private readonly object _sync = new();
    private readonly Dictionary<ushort, PortTraffic> _ports = new();
    private readonly bool _captureMode;

    private HashSet<ushort> _watchedPorts = new();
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

    private CallState _state = CallState.Waiting;
    private ConnectionMode _mode = ConnectionMode.None;
    private DateTime _stateSinceUtc = DateTime.UtcNow;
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
        _captureMode = startLiveCapture;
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

    public void UpdateWatchedPorts(HashSet<ushort> ports)
    {
        lock (_sync)
        {
            _watchedPorts = new HashSet<ushort>(ports);
        }
    }

    private void Start()
    {
        _watchedPorts = NativeMethods.GetProcessUdpPorts(TargetProcesses);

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
                _state = CallState.Error;
                _stateSinceUtc = DateTime.UtcNow;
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

        EmitLog("WinDivert 被动监听已启动，正在等待 QQ 通话...");

        _captureThread = new Thread(CaptureLoop) { IsBackground = true, Name = "WinDivertCapture" };
        _portRefreshThread = new Thread(PortRefreshLoop) { IsBackground = true, Name = "QQPortRefresh" };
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
                var ports = NativeMethods.GetProcessUdpPorts(TargetProcesses);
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
                // 995 = ERROR_OPERATION_ABORTED, 6 = ERROR_INVALID_HANDLE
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

            if (pkt[9] != 17) // UDP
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

        // STUN magic cookie 0x2112A442 at bytes 4..7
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
            if ((b[0] & 0xFE) == 0xFC) // fc00::/7 ULA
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
        Other
    }

    private static PacketKind ClassifyPayload(ReadOnlySpan<byte> payload)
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

        bool isProbe = IsP2pProbe(payload);
        PacketKind kind = ClassifyPayload(payload);
        bool is5b = payload.Length >= 4 && payload[0] == 0x5B;
        bool isServer28 = payload.Length >= 4 && payload[0] == 0x28 && payload[1] == 0x00;

        var pendingLogs = new List<string>();

        lock (_sync)
        {
            if (!_watchedPorts.Contains(localPort))
            {
                return;
            }

            if (isProbe && remotePort > 1024 && !IsRelayPort(remotePort) && IsPublicIp(remoteIp))
            {
                if (_probePeerIp != remoteIp)
                {
                    _probePeerIp = remoteIp;
                    _probePeerPort = 0;
                    pendingLogs.Add($"捕获到 P2P 对端公网 IP: {remoteIp}");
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
                        pendingLogs.Add($"P2P 通道已收到对端回包: {remoteIp}:{remotePort}");
                    }
                }
            }

            if (!_ports.TryGetValue(localPort, out var pt))
            {
                pt = new PortTraffic(localPort);
                _ports[localPort] = pt;
            }

            pt.AddPacket(nowUtc, isOutbound, remoteIp, remotePort, kind, is5b, isServer28);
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
            if (_state == CallState.Error)
            {
                return BuildSnapshotLocked(nowUtc);
            }

            // Prune stale port windows (>5s)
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

            // Select or maintain active media port
            PortTraffic? active = null;
            if (_activePort != 0 && _ports.TryGetValue(_activePort, out var existing))
            {
                var st = existing.GetStats(nowUtc);
                if (st.Total5s > 0 && (st.DownTotal3s > 0 || st.UpTotal3s >= 8))
                {
                    active = existing;
                }
            }

            if (active == null)
            {
                PortTraffic? best = null;
                int bestScore = 0;
                foreach (var kv in _ports)
                {
                    if (!_watchedPorts.Contains(kv.Key))
                    {
                        continue;
                    }

                    var st = kv.Value.GetStats(nowUtc);
                    if (st.DownTotal3s > 0 && st.Total3s >= 8)
                    {
                        int score = st.DownTotal3s * 10 + st.Total3s;
                        if (score > bestScore)
                        {
                            bestScore = score;
                            best = kv.Value;
                        }
                    }
                }

                if (best != null)
                {
                    active = best;
                    if (_activePort != best.LocalPort)
                    {
                        _activePort = best.LocalPort;
                        _callStartUtc = nowUtc;
                        _lastAudioUtc = null;
                        _seen5b = best.Seen5b;
                        pendingLogs.Add($"检测到 QQ 通话媒体流（本地端口 {best.LocalPort}）");
                    }
                }
                else
                {
                    _activePort = 0;
                }
            }

            bool p2pAlive = (nowUtc - _lastP2pProbeInUtc).TotalSeconds <= 5.0;
            bool recentProbeOut = (nowUtc - _lastP2pProbeOutUtc).TotalSeconds <= 4.0;

            CallState nextState = _state;
            ConnectionMode nextMode = _mode;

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

                if (stats.DownAudio2s > 0)
                {
                    _lastAudioUtc = stats.LastAudioUtc ?? nowUtc;
                }

                // Determine connection mode & endpoint
                bool isRelayEndpoint = stats.RemotePort > 0
                    && (IsRelayPort(stats.RemotePort) || active.SeenServer28)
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
                            pendingLogs.Add($"发现中转服务器: {ep}");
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

                // Determine mic state
                double secsSinceAudio = (nowUtc - (_lastAudioUtc ?? _callStartUtc ?? nowUtc)).TotalSeconds;
                if (_seen5b)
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
                    else if (_state == CallState.Waiting && stats.DownCtrl3s > 0 && secsSinceAudio >= 1.5)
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

            if (nextMode != _mode)
            {
                _mode = nextMode;
                pendingLogs.Add(nextMode switch
                {
                    ConnectionMode.P2pDirect => $"连接模式切换为: P2P 直连 ({active?.GetStats(nowUtc).RemoteIp}:{active?.GetStats(nowUtc).RemotePort})",
                    ConnectionMode.RelayWithP2pAlive => $"连接模式: 服务器中转 ({_stickyRelayEndpoint}) · P2P通道已通 ({FormatProbePeerLocked()})",
                    ConnectionMode.RelayWithPunching => $"连接模式: 服务器中转 ({_stickyRelayEndpoint}) + P2P 打洞中",
                    ConnectionMode.Relay => $"连接模式: 服务器中转 ({_stickyRelayEndpoint})",
                    ConnectionMode.P2pPunching => $"正在尝试 P2P 打洞 ({FormatProbePeerLocked()})",
                    _ => "连接已断开"
                });
            }

            if (nextState != _state)
            {
                _state = nextState;
                _stateSinceUtc = nowUtc;
                pendingLogs.Add(nextState switch
                {
                    CallState.Unmuted => "对方开麦中",
                    CallState.Muted => "⚠️ 检测到对方已闭麦",
                    CallState.NetworkLost => "⚠️ 下行中断（对方断网或通话异常）",
                    CallState.Waiting => "通话已结束，等待下一次通话...",
                    _ => string.Empty
                });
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

    private string FormatProbePeerLocked() =>
        _probePeerPort > 0 && !string.IsNullOrEmpty(_probePeerIp)
            ? $"{_probePeerIp}:{_probePeerPort}"
            : _probePeerIp;

    private MonitorSnapshot BuildSnapshotLocked(DateTime nowUtc)
    {
        double downAudioPps = 0;
        double downCtrlPps = 0;
        double upPps = 0;
        string relayEp = _stickyRelayEndpoint;
        string peerIp = FormatProbePeerLocked();

        if (_activePort != 0 && _ports.TryGetValue(_activePort, out var pt))
        {
            var st = pt.GetStats(nowUtc);
            downAudioPps = Math.Round(st.DownAudio2s / 2.0, 1);
            downCtrlPps = Math.Round(st.DownCtrl2s / 2.0, 1);
            upPps = Math.Round(st.UpTotal2s / 2.0, 1);

            if (_mode == ConnectionMode.P2pDirect && !string.IsNullOrEmpty(st.RemoteIp))
            {
                peerIp = $"{st.RemoteIp}:{st.RemotePort}";
                relayEp = string.Empty;
            }
            else if (st.RemotePort > 0 && (IsRelayPort(st.RemotePort) || pt.SeenServer28))
            {
                relayEp = $"{st.RemoteIp}:{st.RemotePort}";
            }
        }

        return new MonitorSnapshot(
            _state,
            _mode,
            _activePort,
            relayEp,
            peerIp,
            downAudioPps,
            downCtrlPps,
            upPps,
            _stateSinceUtc,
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

    private sealed class PortTraffic
    {
        private readonly Queue<PacketEvent> _events = new();
        private readonly Dictionary<(string Ip, ushort Port), int> _remoteCounts = new();

        public ushort LocalPort { get; }
        public bool Seen5b { get; private set; }
        public bool SeenServer28 { get; private set; }
        public int TotalCount => _events.Count;

        public PortTraffic(ushort localPort)
        {
            LocalPort = localPort;
        }

        public void AddPacket(DateTime ts, bool isOutbound, string remoteIp, ushort remotePort, PacketKind kind, bool is5b, bool isServer28)
        {
            if (is5b)
            {
                Seen5b = true;
            }
            if (isServer28)
            {
                SeenServer28 = true;
            }

            _events.Enqueue(new PacketEvent(ts, isOutbound, remoteIp, remotePort, kind));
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
            DateTime? lastAudioUtc = null;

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
                        if (ev.Kind == PacketKind.Audio0x01)
                        {
                            downAudio2s++;
                            lastAudioUtc = ev.Timestamp;
                        }
                        else if (ev.Kind == PacketKind.Ctrl)
                        {
                            downCtrl2s++;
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
                lastAudioUtc,
                bestIp,
                bestPort);
        }
    }

    private readonly record struct PacketEvent(
        DateTime Timestamp,
        bool IsOutbound,
        string RemoteIp,
        ushort RemotePort,
        PacketKind Kind);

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
        DateTime? LastAudioUtc,
        string RemoteIp,
        ushort RemotePort);
}
