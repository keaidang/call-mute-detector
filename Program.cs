using System.Net;

namespace QQMuteDetector;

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
            // 1. Test TryParseUdpPacket on synthetic QQ-framed payloads (RFC 5737 documentation IPs)
            byte[] audioPayload = Convert.FromHexString("5b003f0100000018000000000000000000000000000000000000000000000000");
            byte[] qosPayload = Convert.FromHexString("5b00720e00000000000000000000000000000000000000000000000000000000");
            byte[] probePayload = Convert.FromHexString("020048000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003");

            byte[] pkt = BuildSyntheticIpv4Udp("198.51.100.10", 8001, "192.168.0.100", 55780, audioPayload);
            Assert(CallMonitor.TryParseUdpPacket(pkt, out string sIp, out ushort sPort, out string dIp, out ushort dPort, out var pay), "TryParseUdpPacket failed");
            Assert(sIp == "198.51.100.10" && sPort == 8001 && dIp == "192.168.0.100" && dPort == 55780, "Parsed endpoints mismatch");
            Assert(pay.Length == audioPayload.Length && pay[0] == 0x5B && pay[3] == 0x01, "Parsed payload mismatch");
            Assert(CallMonitor.IsP2pProbe(probePayload), "IsP2pProbe failed on 0x02..0x03 probe");

            // 2. Live QQ UDP port enumeration check
            var livePorts = NativeMethods.GetProcessUdpPorts(new[] { "QQ", "QQEX" });
            Console.WriteLine($"Live QQ UDP ports detected: [{string.Join(", ", livePorts)}]");

            // 3. State machine & mode transitions
            using var mon = new CallMonitor(startLiveCapture: false);
            mon.UpdateWatchedPorts(new HashSet<ushort> { 55780, 49362 });
            var t0 = new DateTime(2026, 12, 16, 13, 0, 0, DateTimeKind.Utc);

            // Feed relay audio + P2P probes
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
            var snap1 = mon.EvaluateState(t0.AddMilliseconds(500));
            Assert(snap1.State == CallState.Unmuted, $"Expected Unmuted, got {snap1.State}");
            Assert(snap1.Mode == ConnectionMode.RelayWithPunching, $"Expected RelayWithPunching, got {snap1.Mode}");
            Assert(snap1.PeerIp == "203.0.113.20", $"Expected PeerIp 203.0.113.20, got {snap1.PeerIp}");
            Assert(snap1.RelayEndpoint == "198.51.100.10:8001", $"Expected RelayEndpoint 198.51.100.10:8001, got {snap1.RelayEndpoint}");

            // Continue audio only (no probes for >4.5s) -> Relay mode while PeerIp stays sticky
            var tAfterProbe = t0.AddSeconds(5);
            for (int i = 0; i < 15; i++)
            {
                var ts = tAfterProbe.AddMilliseconds(i * 100);
                mon.ProcessPacket(false, "198.51.100.10", 8001, "192.168.0.100", 55780, audioPayload, ts);
                mon.ProcessPacket(true, "192.168.0.100", 55780, "198.51.100.10", 8001, audioPayload, ts);
            }
            var snap2 = mon.EvaluateState(tAfterProbe.AddSeconds(1.5));
            Assert(snap2.State == CallState.Unmuted, $"Expected Unmuted at snap2, got {snap2.State}");
            Assert(snap2.Mode == ConnectionMode.Relay, $"Expected Relay, got {snap2.Mode}");
            Assert(snap2.PeerIp == "203.0.113.20", $"Expected sticky PeerIp 203.0.113.20, got {snap2.PeerIp}");

            // Stop 0x01 audio while keeping 0x0e QoS packets for >2.2s -> Muted
            var tMuteStart = tAfterProbe.AddSeconds(2);
            for (int i = 0; i < 6; i++)
            {
                var ts = tMuteStart.AddMilliseconds(i * 500);
                mon.ProcessPacket(false, "198.51.100.10", 8001, "192.168.0.100", 55780, qosPayload, ts);
                mon.ProcessPacket(true, "192.168.0.100", 55780, "198.51.100.10", 8001, audioPayload, ts);
            }
            var snap3 = mon.EvaluateState(tMuteStart.AddSeconds(2.6));
            Assert(snap3.State == CallState.Muted, $"Expected Muted, got {snap3.State}");
            Assert(snap3.Mode == ConnectionMode.Relay, $"Expected Relay during mute, got {snap3.Mode}");

            // Resume 0x01 audio -> Unmuted
            var tResume = tMuteStart.AddSeconds(3);
            for (int i = 0; i < 6; i++)
            {
                mon.ProcessPacket(false, "198.51.100.10", 8001, "192.168.0.100", 55780, audioPayload, tResume.AddMilliseconds(i * 40));
            }
            var snap4 = mon.EvaluateState(tResume.AddMilliseconds(300));
            Assert(snap4.State == CallState.Unmuted, $"Expected Unmuted after resume, got {snap4.State}");

            // Test P2pDirect mode on a non-relay port
            using var p2pMon = new CallMonitor(startLiveCapture: false);
            p2pMon.UpdateWatchedPorts(new HashSet<ushort> { 56000 });
            for (int i = 0; i < 10; i++)
            {
                var ts = t0.AddMilliseconds(i * 40);
                p2pMon.ProcessPacket(false, "203.0.113.20", 58773, "192.168.0.100", 56000, audioPayload, ts);
                p2pMon.ProcessPacket(true, "192.168.0.100", 56000, "203.0.113.20", 58773, audioPayload, ts);
            }
            var snapP2p = p2pMon.EvaluateState(t0.AddMilliseconds(500));
            Assert(snapP2p.State == CallState.Unmuted, $"Expected P2P Unmuted, got {snapP2p.State}");
            Assert(snapP2p.Mode == ConnectionMode.P2pDirect, $"Expected P2pDirect, got {snapP2p.Mode}");
            Assert(snapP2p.PeerIp == "203.0.113.20:58773", $"Expected PeerIp 203.0.113.20:58773, got {snapP2p.PeerIp}");

            // Regression test: relay on port 8800 (198.51.100.88:8800 with 0x5b..0e + 0x28..00) + bidirectional P2P keepalive (203.0.113.42:45130)
            byte[] server28Payload = Convert.FromHexString("280000001d000000000000000000000000000000000000000000000000000000");
            using var regMon = new CallMonitor(startLiveCapture: false);
            regMon.UpdateWatchedPorts(new HashSet<ushort> { 61902, 63926 });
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
            var snapReg = regMon.EvaluateState(t0.AddMilliseconds(2900));
            Assert(snapReg.State == CallState.Muted, $"Expected Muted in regression test, got {snapReg.State}");
            Assert(snapReg.Mode == ConnectionMode.RelayWithP2pAlive, $"Expected RelayWithP2pAlive, got {snapReg.Mode}");
            Assert(snapReg.RelayEndpoint == "198.51.100.88:8800", $"Expected RelayEndpoint 198.51.100.88:8800, got {snapReg.RelayEndpoint}");
            Assert(snapReg.PeerIp == "203.0.113.42:45130", $"Expected PeerIp 203.0.113.42:45130, got {snapReg.PeerIp}");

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
        buf[0] = 0x45; // IPv4, IHL=5
        buf[2] = (byte)(totalLen >> 8);
        buf[3] = (byte)(totalLen & 0xFF);
        buf[8] = 64;   // TTL
        buf[9] = 17;   // UDP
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
