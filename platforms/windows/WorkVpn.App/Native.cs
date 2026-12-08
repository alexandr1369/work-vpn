using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]

namespace WorkVpn;

internal enum RetiredAdapterCheck : uint
{
    Clear = 1, IdentityConflict, InterfaceStillPresent, AddressStillPresent, RouteStillPresent,
    InterfaceTable, AddressTable, RouteTable, LuidReassigned, LuidOwnerLookup
}

[SupportedOSPlatform("windows")]
internal static class Native
{
    const string Library = "work-vpn-guard.dll";
    [DllImport(Library, EntryPoint = "wv_arm")] internal static extern uint Arm(uint ip, ushort port);
    [DllImport(Library, EntryPoint = "wv_verify")] internal static extern uint Verify(uint ip, ushort port);
    [DllImport(Library, EntryPoint = "wv_seal")] internal static extern uint Seal();
    [DllImport(Library, EntryPoint = "wv_permit")] internal static extern uint Permit(ulong luid, uint ip);
    [DllImport(Library, EntryPoint = "wv_verify_permit")] internal static extern uint VerifyPermit(ulong luid, uint ip);
    [DllImport(Library, EntryPoint = "wv_disarm")] internal static extern uint Disarm();
    [DllImport(Library, EntryPoint = "wv_is_clear")] internal static extern uint IsClear();
    [DllImport(Library, EntryPoint = "wv_job")] private static extern uint Job(IntPtr process, out IntPtr handle);
    [DllImport(Library, EntryPoint = "wv_stop")] internal static extern uint RequestConsoleStop(int pid);
    [DllImport(Library, EntryPoint = "wv_pipe_client_token")]
    internal static extern uint CapturePipeClientToken(SafePipeHandle pipe, out SafeAccessTokenHandle token);
    [DllImport(Library, EntryPoint = "wv_wintun_inventory")] internal static extern uint WintunInventory(in Guid instance, out uint bits);
    [DllImport(Library, EntryPoint = "wv_wintun_remove")] internal static extern uint RemoveWintun(in Guid instance);
    [DllImport(Library, EntryPoint = "wv_route_inspect")]
    internal static extern uint InspectRoute(in Guid adapter, ulong luid, uint network, byte length, uint metric, out RouteMatch match);
    [DllImport(Library, EntryPoint = "wv_route_add")]
    internal static extern uint AddRoute(in Guid adapter, ulong luid, uint network, byte length, uint metric);
    [DllImport(Library, EntryPoint = "wv_route_remove")]
    internal static extern uint RemoveRoute(in Guid adapter, ulong luid, uint network, byte length, uint metric);
    [DllImport(Library, EntryPoint = "wv_adapter_routes_clear")]
    internal static extern uint AdapterRoutesClear(in Guid adapter, ulong luid, out uint clear);
    [DllImport(Library, EntryPoint = "wv_retired_adapter_clear")]
    internal static extern uint RetiredAdapterClear(in Guid adapter, ulong luid, out RetiredAdapterCheck check);
    [DllImport(Library, EntryPoint = "wv_adapter_configure", CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern uint ConfigureAdapter(in Guid adapter, ulong luid, uint address, uint mtu, string nameservers);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] internal static extern uint GetACP();

    internal static void Check(uint result)
    {
        if (result != 0) throw new Win32Exception(unchecked((int)result));
    }

    internal static IntPtr CreateProcessJob(IntPtr process)
    {
        Check(Job(process, out IntPtr handle));
        return handle;
    }
}
