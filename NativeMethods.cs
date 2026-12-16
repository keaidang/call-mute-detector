using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;

namespace CallMuteDetector;

public enum AppKind
{
    Unknown,
    QQ,
    WeChat
}

internal static class NativeMethods
{
    public const uint WINDIVERT_LAYER_NETWORK = 0;
    public const ulong WINDIVERT_FLAG_SNIFF = 1;
    public const uint WINDIVERT_SHUTDOWN_BOTH = 3;

    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    private static readonly (string Name, AppKind Kind)[] WatchedProcesses =
    {
        ("QQ", AppKind.QQ),
        ("QQEX", AppKind.QQ),
        ("Weixin", AppKind.WeChat),
        ("WeChat", AppKind.WeChat),
        ("WeChatAppEx", AppKind.WeChat)
    };

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetDllDirectory(string lpPathName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibrary(string lpFileName);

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
    /// Extracts embedded WinDivert.dll and WinDivert64.sys to %LocalAppData%\CallMuteDetector\driver-2.2.2
    /// and preloads WinDivert.dll so a single copied .exe runs standalone anywhere.
    /// </summary>
    public static bool EnsureWinDivertReady(out string error)
    {
        error = string.Empty;
        try
        {
            string driverDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "CallMuteDetector",
                "driver-2.2.2");
            Directory.CreateDirectory(driverDir);

            var asm = Assembly.GetExecutingAssembly();
            string dllPath = Path.Combine(driverDir, "WinDivert.dll");
            string sysPath = Path.Combine(driverDir, "WinDivert64.sys");

            ExtractEmbeddedFile(asm, "CallMuteDetector.Embedded.WinDivert.dll", dllPath);
            ExtractEmbeddedFile(asm, "CallMuteDetector.Embedded.WinDivert64.sys", sysPath);

            SetDllDirectory(driverDir);
            IntPtr mod = LoadLibrary(dllPath);
            if (mod == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                error = $"加载内置 WinDivert.dll 失败 (错误码 {err})";
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            error = $"释放内置驱动文件失败: {ex.Message}";
            return false;
        }
    }

    private static void ExtractEmbeddedFile(Assembly asm, string resourceName, string destPath)
    {
        using Stream? resStream = asm.GetManifestResourceStream(resourceName);
        if (resStream == null)
        {
            throw new FileNotFoundException($"Missing embedded resource: {resourceName}");
        }

        if (File.Exists(destPath))
        {
            var info = new FileInfo(destPath);
            if (info.Length == resStream.Length)
            {
                return;
            }
        }

        try
        {
            using var fs = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.Read);
            resStream.CopyTo(fs);
        }
        catch (IOException) when (File.Exists(destPath) && new FileInfo(destPath).Length > 0)
        {
            // Driver .sys may already be locked by running WinDivert kernel service; reuse existing file.
        }
    }

    /// <summary>
    /// Returns all IPv4 and IPv6 local UDP ports owned by QQ or WeChat processes, excluding mDNS 5353.
    /// </summary>
    public static Dictionary<ushort, AppKind> GetWatchedUdpPorts()
    {
        var pidKindMap = new Dictionary<int, AppKind>();
        foreach (var (procName, kind) in WatchedProcesses)
        {
            try
            {
                foreach (var p in Process.GetProcessesByName(procName))
                {
                    try
                    {
                        pidKindMap[p.Id] = kind;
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

        var result = new Dictionary<ushort, AppKind>();
        if (pidKindMap.Count == 0)
        {
            return result;
        }

        ReadUdpTable(AF_INET, 12, 4, 8, pidKindMap, result);
        ReadUdpTable(AF_INET6, 28, 20, 24, pidKindMap, result);

        return result;
    }

    public static HashSet<ushort> GetProcessUdpPorts(string[] processNames)
    {
        var pidKindMap = new Dictionary<int, AppKind>();
        foreach (var procName in processNames)
        {
            try
            {
                foreach (var p in Process.GetProcessesByName(procName))
                {
                    try
                    {
                        pidKindMap[p.Id] = AppKind.QQ;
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

        var map = new Dictionary<ushort, AppKind>();
        if (pidKindMap.Count > 0)
        {
            ReadUdpTable(AF_INET, 12, 4, 8, pidKindMap, map);
            ReadUdpTable(AF_INET6, 28, 20, 24, pidKindMap, map);
        }

        return new HashSet<ushort>(map.Keys);
    }

    private static void ReadUdpTable(
        int addressFamily,
        int rowStride,
        int portOffset,
        int pidOffset,
        Dictionary<int, AppKind> pidKindMap,
        Dictionary<ushort, AppKind> result)
    {
        int bufferSize = 0;
        int ret = GetExtendedUdpTable(IntPtr.Zero, ref bufferSize, false, addressFamily, UDP_TABLE_OWNER_PID, 0);
        if (ret != ERROR_INSUFFICIENT_BUFFER && bufferSize <= 0)
        {
            return;
        }

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            ret = GetExtendedUdpTable(buffer, ref bufferSize, false, addressFamily, UDP_TABLE_OWNER_PID, 0);
            if (ret != 0)
            {
                return;
            }

            int numEntries = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            for (int i = 0; i < numEntries; i++)
            {
                int rawPort = Marshal.ReadInt32(rowPtr, portOffset);
                int pid = Marshal.ReadInt32(rowPtr, pidOffset);
                if (pidKindMap.TryGetValue(pid, out var kind))
                {
                    ushort port = (ushort)(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF));
                    if (port != 0 && port != 5353)
                    {
                        result[port] = kind;
                    }
                }
                rowPtr = IntPtr.Add(rowPtr, rowStride);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }
}
