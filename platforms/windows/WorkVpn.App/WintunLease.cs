using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace WorkVpn;

[SupportedOSPlatform("windows")]
internal sealed class WintunLease : IDisposable
{
    internal const uint ForeignDevice = 1;
    internal const uint OwnDevice = 2;
    internal static string Library => Path.Combine(AppContext.BaseDirectory, "engine", "wintun.dll");

    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)]
    private delegate IntPtr CreateAdapter(string name, string type, in Guid instance);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void GetLuid(IntPtr adapter, out ulong luid);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void CloseAdapter(IntPtr adapter);

    // Wintun can queue cleanup work. Keep its module loaded until the service exits.
    private static readonly Lazy<IntPtr> module = new(() => NativeLibrary.Load(Library));
    private readonly CloseAdapter close;
    private IntPtr handle;
    internal ulong Luid { get; }
    internal Guid InterfaceId { get; }

    internal WintunLease(Guid instance, string name)
    {
        var library = module.Value;
        var create = Marshal.GetDelegateForFunctionPointer<CreateAdapter>(NativeLibrary.GetExport(library, "WintunCreateAdapter"));
        var getLuid = Marshal.GetDelegateForFunctionPointer<GetLuid>(NativeLibrary.GetExport(library, "WintunGetAdapterLUID"));
        close = Marshal.GetDelegateForFunctionPointer<CloseAdapter>(NativeLibrary.GetExport(library, "WintunCloseAdapter"));
        handle = create(name, "Work VPN", in instance);
        if (handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            getLuid(handle, out ulong luid);
            Native.Check(ConvertInterfaceLuidToGuid(in luid, out var interfaceId));
            if (interfaceId == Guid.Empty || luid == 0) throw new InvalidOperationException("Invalid Wintun identity.");
            Luid = luid;
            InterfaceId = interfaceId;
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal static uint Inventory(Guid instance)
    {
        Native.Check(Native.WintunInventory(in instance, out uint bits));
        return bits;
    }

    public void Dispose()
    {
        if (handle == IntPtr.Zero) return;
        close(handle);
        handle = IntPtr.Zero;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint ConvertInterfaceLuidToGuid(in ulong luid, out Guid guid);
}
