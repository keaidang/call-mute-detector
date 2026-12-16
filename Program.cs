using System.Net;

namespace CallMuteDetector;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--self-test")
        {
            return RunSelfTest();
        }

        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, exArgs) => WriteCrashLog(exArgs.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, exArgs) =>
        {
            if (exArgs.ExceptionObject is Exception ex)
            {
                WriteCrashLog(ex);
            }
        };

        ApplicationConfiguration.Initialize();
        Application.Run(new FloatingForm());
        return 0;
    }

    private static void WriteCrashLog(Exception ex)
    {
        try
        {
            string logPath = Path.Combine(AppContext.BaseDirectory, "crash.log");
            File.AppendAllText(logPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {ex}{Environment.NewLine}{Environment.NewLine}");
        }
        catch
        {
            // Ignore logging errors.
        }
    }

    private static int RunSelfTest()
    {
        try
        {
            // 0. Verify embedded WinDivert extraction & LoadLibrary
            Assert(NativeMethods.EnsureWinDivertReady(out string divertErr), $"EnsureWinDivertReady failed: {divertErr}");
            Console.WriteLine("Embedded WinDivert extraction & LoadLibrary OK");

            // 1. Test TryParseUdpPacket on synthetic QQ-framed payloads (RFC 5737 documentation IPs)
            byte[] audioPayload = Convert.FromHexString("5b003f0100000018000000000000000000000000000000000000000000000000");
            byte[] qosPayload = Convert.FromHexString("5b00720e00000000000000000000000000000000000000000000000000000000");
            byte[] probePayload = Convert.FromHexString("020048000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003");

            byte[] pkt = BuildSyntheticIpv4Udp("198.51.100.10", 8001, "192.168.0.100", 55780, audioPayload);
            Assert(CallMonitor.TryParseUdpPacket(pkt, out string sIp, out ushort sPort, out string dIp, out ushort dPort, out var pay), "TryParseUdpPacket failed");
            Assert(sIp == "198.51.100.10" && sPort == 8001 && dIp == "192.168.0.100" && dPort == 55780, "Parsed endpoints mismatch");
            Assert(pay.Length == audioPayload.Length && pay[0] == 0x5B && pay[3] == 0x01, "Parsed payload mismatch");
            Assert(CallMonitor.IsP2pProbe(probePayload), "IsP2pProbe failed on 0x02..0x03 probe");

            // 2. Live QQ & WeChat UDP port enumeration check (IPv4 + IPv6 dual-stack)
            var watchedLive = NativeMethods.GetWatchedUdpPorts();
            var liveSummary = string.Join(", ", watchedLive.Select(kv => $"{kv.Key}:{kv.Value}"));
            Console.WriteLine($"Live watched UDP ports detected: [{liveSummary}]");

            // 3. QQ State machine & mode transitions
            using var mon = new CallMonitor(startLiveCapture: false);
            mon.UpdateWatchedPorts(new HashSet<ushort> { 55780, 49362 }, AppKind.QQ);
            var t0 = new DateTime(2026, 12, 16, 13, 0, 0, DateTimeKind.Utc);

            for (int i = 0; i < 12; i++)
            {
                var ts = t0.AddMilliseconds(i * 40);
                mon.ProcessPacket(false, "198.51.100.10", 8001, "192.168.0.100", 55780, audioPayload, ts);
                mon.ProcessPacket(true, "192.168.0.100", 55780, "198.51.100.10", 8001, audioPayload, ts);
                if (i < 4)
                {
                    mon.ProcessPacket(true, "192.168.0.100", 49362, "203.0.113.20", (ushort)(58750 + i), probePayload, ts);
                }
            }
            var snap1 = mon.EvaluateState(t0.AddMilliseconds(500)).Qq;
            Assert(snap1.State == CallState.Unmuted, $"Expected Unmuted, got {snap1.State}");
            Assert(snap1.Mode == ConnectionMode.RelayWithPunching, $"Expected RelayWithPunching, got {snap1.Mode}");
            Assert(snap1.PeerIp == "203.0.113.20", $"Expected PeerIp 203.0.113.20, got {snap1.PeerIp}");
            Assert(snap1.RelayEndpoint == "198.51.100.10:8001", $"Expected RelayEndpoint 198.51.100.10:8001, got {snap1.RelayEndpoint}");

            var tAfterProbe = t0.AddSeconds(5);
            for (int i = 0; i < 15; i++)
            {
                var ts = tAfterProbe.AddMilliseconds(i * 100);
                mon.ProcessPacket(false, "198.51.100.10", 8001, "192.168.0.100", 55780, audioPayload, ts);
                mon.ProcessPacket(true, "192.168.0.100", 55780, "198.51.100.10", 8001, audioPayload, ts);
            }
            var snap2 = mon.EvaluateState(tAfterProbe.AddSeconds(1.5)).Qq;
            Assert(snap2.State == CallState.Unmuted, $"Expected Unmuted at snap2, got {snap2.State}");
            Assert(snap2.Mode == ConnectionMode.Relay, $"Expected Relay, got {snap2.Mode}");
            Assert(snap2.PeerIp == "203.0.113.20", $"Expected sticky PeerIp 203.0.113.20, got {snap2.PeerIp}");

            var tMuteStart = tAfterProbe.AddSeconds(2);
            for (int i = 0; i < 6; i++)
            {
                var ts = tMuteStart.AddMilliseconds(i * 500);
                mon.ProcessPacket(false, "198.51.100.10", 8001, "192.168.0.100", 55780, qosPayload, ts);
                mon.ProcessPacket(true, "192.168.0.100", 55780, "198.51.100.10", 8001, audioPayload, ts);
            }
            var snap3 = mon.EvaluateState(tMuteStart.AddSeconds(2.6)).Qq;
            Assert(snap3.State == CallState.Muted, $"Expected Muted, got {snap3.State}");
            Assert(snap3.Mode == ConnectionMode.Relay, $"Expected Relay during mute, got {snap3.Mode}");

            var tResume = tMuteStart.AddSeconds(3);
            for (int i = 0; i < 6; i++)
            {
                mon.ProcessPacket(false, "198.51.100.10", 8001, "192.168.0.100", 55780, audioPayload, tResume.AddMilliseconds(i * 40));
            }
            var snap4 = mon.EvaluateState(tResume.AddMilliseconds(300)).Qq;
            Assert(snap4.State == CallState.Unmuted, $"Expected Unmuted after resume, got {snap4.State}");

            // P2pDirect mode test
            using var p2pMon = new CallMonitor(startLiveCapture: false);
            p2pMon.UpdateWatchedPorts(new HashSet<ushort> { 56000 }, AppKind.QQ);
            for (int i = 0; i < 10; i++)
            {
                var ts = t0.AddMilliseconds(i * 40);
                p2pMon.ProcessPacket(false, "203.0.113.20", 58773, "192.168.0.100", 56000, audioPayload, ts);
                p2pMon.ProcessPacket(true, "192.168.0.100", 56000, "203.0.113.20", 58773, audioPayload, ts);
            }
            var snapP2p = p2pMon.EvaluateState(t0.AddMilliseconds(500)).Qq;
            Assert(snapP2p.State == CallState.Unmuted, $"Expected P2P Unmuted, got {snapP2p.State}");
            Assert(snapP2p.Mode == ConnectionMode.P2pDirect, $"Expected P2pDirect, got {snapP2p.Mode}");
            Assert(snapP2p.PeerIp == "203.0.113.20:58773", $"Expected PeerIp 203.0.113.20:58773, got {snapP2p.PeerIp}");

            // QQ port 8800 + P2P alive regression test
            byte[] server28Payload = Convert.FromHexString("280000001d000000000000000000000000000000000000000000000000000000");
            using var regMon = new CallMonitor(startLiveCapture: false);
            regMon.UpdateWatchedPorts(new HashSet<ushort> { 61902, 63926 }, AppKind.QQ);
            for (int i = 0; i < 8; i++)
            {
                var ts = t0.AddMilliseconds(i * 400);
                regMon.ProcessPacket(false, "198.51.100.88", 8800, "192.168.0.100", 61902, qosPayload, ts);
                regMon.ProcessPacket(true, "192.168.0.100", 61902, "198.51.100.88", 8800, qosPayload, ts);
                regMon.ProcessPacket(false, "198.51.100.88", 8800, "192.168.0.100", 61902, server28Payload, ts);
                if (i < 4)
                {
                    regMon.ProcessPacket(true, "192.168.0.100", 63926, "203.0.113.42", 45130, probePayload, ts);
                    regMon.ProcessPacket(false, "203.0.113.42", 45130, "192.168.0.100", 63926, probePayload, ts.AddMilliseconds(30));
                }
                regMon.EvaluateState(ts);
            }
            var snapReg = regMon.EvaluateState(t0.AddMilliseconds(2900)).Qq;
            Assert(snapReg.State == CallState.Muted, $"Expected Muted in regression test, got {snapReg.State}");
            Assert(snapReg.Mode == ConnectionMode.RelayWithP2pAlive, $"Expected RelayWithP2pAlive, got {snapReg.Mode}");
            Assert(snapReg.RelayEndpoint == "198.51.100.88:8800", $"Expected RelayEndpoint 198.51.100.88:8800, got {snapReg.RelayEndpoint}");
            Assert(snapReg.PeerIp == "203.0.113.42:45130", $"Expected PeerIp 203.0.113.42:45130, got {snapReg.PeerIp}");

            // 4. WeChat state machine tests (including {75, 83, 99} re-mute codec switch!)
            byte[] MakeWxRelay(int len) { var b = new byte[len]; b[0] = 0x98; return b; }
            byte[] MakeWxP2p(int len) { var b = new byte[len]; b[0] = 0xA4; return b; }
            byte[] wxMuteSig = new byte[41];
            wxMuteSig[0] = 0x96;
            wxMuteSig[14] = 0x70;

            using var wxMon = new CallMonitor(startLiveCapture: false);
            wxMon.UpdateWatchedPorts(new Dictionary<ushort, AppKind>
            {
                [50061] = AppKind.WeChat,
                [36123] = AppKind.WeChat
            });

            // 4a. Unmuted WeChat speaking (variable lengths 90..155)
            for (int i = 0; i < 16; i++)
            {
                var ts = t0.AddMilliseconds(i * 30);
                wxMon.ProcessPacket(false, "198.51.100.20", 8080, "192.168.0.100", 50061, MakeWxRelay(95 + (i % 8) * 9), ts);
                wxMon.ProcessPacket(true, "192.168.0.100", 50061, "198.51.100.20", 8080, MakeWxRelay(88), ts);
                wxMon.ProcessPacket(false, "203.0.113.55", 58144, "192.168.0.100", 36123, MakeWxP2p(80 + (i % 8) * 9), ts);
                wxMon.ProcessPacket(true, "192.168.0.100", 36123, "203.0.113.55", 58144, MakeWxP2p(73), ts);
            }
            var wxSnap1 = wxMon.EvaluateState(t0.AddMilliseconds(500)).WeChat;
            Assert(wxSnap1.App == AppKind.WeChat, $"Expected WeChat, got {wxSnap1.App}");
            Assert(wxSnap1.State == CallState.Unmuted, $"Expected WeChat Unmuted, got {wxSnap1.State}");
            Assert(wxSnap1.Mode == ConnectionMode.RelayWithP2pAlive, $"Expected RelayWithP2pAlive, got {wxSnap1.Mode}");
            Assert(wxSnap1.RelayEndpoint == "198.51.100.20:8080", $"Expected RelayEndpoint 198.51.100.20:8080, got {wxSnap1.RelayEndpoint}");
            Assert(wxSnap1.PeerIp == "203.0.113.55:58144", $"Expected PeerIp 203.0.113.55:58144, got {wxSnap1.PeerIp}");

            // 4b. Unmuted quiet WeChat (silence lengths {80, 88} WITHOUT 0x96..0x70) -> MUST stay Unmuted
            var tWxQuiet = t0.AddSeconds(3);
            for (int i = 0; i < 40; i++)
            {
                var ts = tWxQuiet.AddMilliseconds(i * 30);
                wxMon.ProcessPacket(false, "198.51.100.20", 8080, "192.168.0.100", 50061, MakeWxRelay(i % 3 == 0 ? 88 : 80), ts);
                wxMon.ProcessPacket(true, "192.168.0.100", 50061, "198.51.100.20", 8080, MakeWxRelay(88), ts);
            }
            var wxSnap2 = wxMon.EvaluateState(tWxQuiet.AddMilliseconds(1500)).WeChat;
            Assert(wxSnap2.State == CallState.Unmuted, $"Expected WeChat quiet to remain Unmuted, got {wxSnap2.State}");

            // 4c. Muted WeChat with {75, 83, 99} silence lengths + 0x96..0x70 (reproducing port 50061 bug!)
            var tWxMute = t0.AddSeconds(6.5);
            for (int i = 0; i < 40; i++)
            {
                var ts = tWxMute.AddMilliseconds(i * 30);
                int slen = (i % 15 == 0) ? 99 : ((i % 3 == 0) ? 83 : 75);
                wxMon.ProcessPacket(false, "198.51.100.20", 8080, "192.168.0.100", 50061, MakeWxRelay(slen), ts);
                wxMon.ProcessPacket(true, "192.168.0.100", 50061, "198.51.100.20", 8080, MakeWxRelay(75), ts);
            }
            wxMon.ProcessPacket(false, "198.51.100.20", 8080, "192.168.0.100", 50061, wxMuteSig, tWxMute.AddMilliseconds(250));
            wxMon.ProcessPacket(false, "198.51.100.20", 8080, "192.168.0.100", 50061, wxMuteSig, tWxMute.AddMilliseconds(750));
            var wxSnap3 = wxMon.EvaluateState(tWxMute.AddMilliseconds(1300)).WeChat;
            Assert(wxSnap3.State == CallState.Muted, $"Expected WeChat Muted on {{75,83,99}}, got {wxSnap3.State}");
            Assert(wxSnap3.DownAudioPps == 0, $"Expected DownAudioPps 0 when locked silence, got {wxSnap3.DownAudioPps}");

            // 4d. Resume speaking -> Unmuted
            var tWxResume = t0.AddSeconds(10);
            for (int i = 0; i < 16; i++)
            {
                var ts = tWxResume.AddMilliseconds(i * 30);
                wxMon.ProcessPacket(false, "198.51.100.20", 8080, "192.168.0.100", 50061, MakeWxRelay(100 + (i % 8) * 10), ts);
            }
            var wxSnap4 = wxMon.EvaluateState(tWxResume.AddMilliseconds(500)).WeChat;
            Assert(wxSnap4.State == CallState.Unmuted, $"Expected WeChat Unmuted after resume, got {wxSnap4.State}");

            // 5. Simultaneous QQ + WeChat dual-call isolation test
            using var dualMon = new CallMonitor(startLiveCapture: false);
            dualMon.UpdateWatchedPorts(new Dictionary<ushort, AppKind>
            {
                [55780] = AppKind.QQ,
                [50061] = AppKind.WeChat,
                [36123] = AppKind.WeChat
            });
            for (int i = 0; i < 30; i++)
            {
                var ts = t0.AddMilliseconds(i * 30);
                // QQ active unmuted
                dualMon.ProcessPacket(false, "198.51.100.10", 8001, "192.168.0.100", 55780, audioPayload, ts);
                dualMon.ProcessPacket(true, "192.168.0.100", 55780, "198.51.100.10", 8001, audioPayload, ts);
                // WeChat muted ({75,83}) + P2P alive
                int slen = (i % 3 == 0) ? 83 : 75;
                dualMon.ProcessPacket(false, "198.51.100.80", 8080, "192.168.0.100", 50061, MakeWxRelay(slen), ts);
                dualMon.ProcessPacket(true, "192.168.0.100", 50061, "198.51.100.80", 8080, MakeWxRelay(75), ts);
                if (i < 6)
                {
                    dualMon.ProcessPacket(false, "203.0.113.55", 58144, "192.168.0.100", 36123, MakeWxP2p(73), ts);
                }
            }
            dualMon.ProcessPacket(false, "198.51.100.80", 8080, "192.168.0.100", 50061, wxMuteSig, t0.AddMilliseconds(200));
            dualMon.ProcessPacket(false, "198.51.100.80", 8080, "192.168.0.100", 50061, wxMuteSig, t0.AddMilliseconds(700));
            var dualSnap = dualMon.EvaluateState(t0.AddMilliseconds(1000));
            Assert(dualSnap.BothActive, "Expected BothActive == true");
            Assert(dualSnap.Qq.State == CallState.Unmuted, $"Expected dual QQ Unmuted, got {dualSnap.Qq.State}");
            Assert(dualSnap.WeChat.State == CallState.Muted, $"Expected dual WeChat Muted, got {dualSnap.WeChat.State}");
            Assert(dualSnap.Qq.RelayEndpoint == "198.51.100.10:8001", $"Dual QQ relay mismatch: {dualSnap.Qq.RelayEndpoint}");
            Assert(dualSnap.WeChat.RelayEndpoint == "198.51.100.80:8080", $"Dual WeChat relay mismatch: {dualSnap.WeChat.RelayEndpoint}");
            Assert(dualSnap.WeChat.PeerIp == "203.0.113.55:58144", $"Dual WeChat peer mismatch: {dualSnap.WeChat.PeerIp}");

            Console.WriteLine("ALL SELF-TESTS PASSED");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"SELF-TEST FAILED: {ex}");
            return 1;
        }
    }

    private static byte[] BuildSyntheticIpv4Udp(string srcIp, ushort srcPort, string dstIp, ushort dstPort, byte[] payload)
    {
        int totalLen = 20 + 8 + payload.Length;
        var buf = new byte[totalLen];
        buf[0] = 0x45;
        buf[2] = (byte)(totalLen >> 8);
        buf[3] = (byte)(totalLen & 0xFF);
        buf[8] = 64;
        buf[9] = 17;
        Buffer.BlockCopy(IPAddress.Parse(srcIp).GetAddressBytes(), 0, buf, 12, 4);
        Buffer.BlockCopy(IPAddress.Parse(dstIp).GetAddressBytes(), 0, buf, 16, 4);

        int udpLen = 8 + payload.Length;
        buf[20] = (byte)(srcPort >> 8);
        buf[21] = (byte)(srcPort & 0xFF);
        buf[22] = (byte)(dstPort >> 8);
        buf[23] = (byte)(dstPort & 0xFF);
        buf[24] = (byte)(udpLen >> 8);
        buf[25] = (byte)(udpLen & 0xFF);
        Buffer.BlockCopy(payload, 0, buf, 28, payload.Length);
        return buf;
    }

    private static void Assert(bool cond, string message)
    {
        if (!cond)
        {
            throw new InvalidOperationException(message);
        }
    }
}
