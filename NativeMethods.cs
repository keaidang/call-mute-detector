using System.Diagnostics;
using System.Runtime.InteropServices;

namespace QQMuteDetector;

internal static class NativeMethods
{
    public const uint WINDIVERT_LAYER_NETWORK = 0;
    public const ulong WINDIVERT_FLAG_SNIFF = 1;
    public const uint WINDIVERT_SHUTDOWN_BOTH = 3;

    private const int AF_INET = 2;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    public static extern IntPtr WinDivertOpen(
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        uint layer,
        short priority,
        ulong flags);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertRecv(
        IntPtr handle,
        byte[] pPacket,
        uint packetLen,
        out uint pRecvLen,
        byte[] pAddr);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertShutdown(IntPtr handle, uint how);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertClose(IntPtr handle);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    public static bool IsInvalidHandle(IntPtr handle) =>
        handle == IntPtr.Zero || handle == new IntPtr(-1);

    /// <summary>
    /// Returns all IPv4 local UDP ports owned by the given process names (e.g. QQ, QQEX), excluding mDNS 5353.
    /// </summary>
    public static HashSet<ushort> GetProcessUdpPorts(string[] processNames)
    {
        var result = new HashSet<ushort>();
        var targetPids = new HashSet<int>();

        foreach (var procName in processNames)
        {
            try
            {
                foreach (var p in Process.GetProcessesByName(procName))
                {
                    try
                    {
                        targetPids.Add(p.Id);
                    }
                    finally
                    {
                        p.Dispose();
                    }
                }
            }
            catch
            {
                // Ignore transient process enumeration errors.
            }
        }

        if (targetPids.Count == 0)
        {
            return result;
        }

        int bufferSize = 0;
        int ret = GetExtendedUdpTable(IntPtr.Zero, ref bufferSize, false, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (ret != ERROR_INSUFFICIENT_BUFFER && bufferSize <= 0)
        {
            return result;
        }

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            ret = GetExtendedUdpTable(buffer, ref bufferSize, false, AF_INET, UDP_TABLE_OWNER_PID, 0);
            if (ret != 0)
            {
                return result;
            }

            int numEntries = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            // MIB_UDPROW_OWNER_PID: dwLocalAddr (4) + dwLocalPort (4) + dwOwningPid (4) = 12 bytes
            for (int i = 0; i < numEntries; i++)
            {
                int rawPort = Marshal.ReadInt32(rowPtr, 4);
                int pid = Marshal.ReadInt32(rowPtr, 8);
                if (targetPids.Contains(pid))
                {
                    ushort port = (ushort)(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF));
                    if (port != 0 && port != 5353)
                    {
                        result.Add(port);
                    }
                }
                rowPtr = IntPtr.Add(rowPtr, 12);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return result;
    }
}
