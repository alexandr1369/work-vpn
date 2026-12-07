using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace WorkVpn;

[SupportedOSPlatform("windows")]
internal static class ControlPipe
{
    const string Name = "WorkVPN.Control.v1";
    const int MaxMessage = 32 * 1024;

    internal static bool ServiceIsStopped()
    {
        IntPtr manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) return false;
        try
        {
            IntPtr service = OpenService(manager, "WorkVPN", 4);
            if (service == IntPtr.Zero) return false;
            try
            {
                return QueryServiceStatusEx(service, 0, out var status, (uint)Marshal.SizeOf<ServiceStatus>(), out _) &&
                    status.State == 1 && status.Pid == 0;
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    public static async Task<Reply> SendAsync(Request request)
    {
        using var pipe = new NamedPipeClientStream(".", Name, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
        await pipe.ConnectAsync(5000);
        VerifyServer(pipe);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        await WriteAsync(pipe, request, timeout.Token);
        return await ReadAsync<Reply>(pipe, timeout.Token);
    }

    public static async Task ListenAsync(Settings settings, Controller controller, WindowsBackend backend,
        Action<string> log, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            string phase = "creating pipe";
            try
            {
                var security = new PipeSecurity();
                security.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                    PipeAccessRights.FullControl, AccessControlType.Deny));
                foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                    security.AddAccessRule(new(new SecurityIdentifier(sid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
                var profile = settings.ReadProfile();
                var operatorSid = profile == null ? null : new SecurityIdentifier(profile.OperatorSid);
                if (operatorSid != null)
                    security.AddAccessRule(new(operatorSid,
                        PipeAccessRights.ReadWrite, AccessControlType.Allow));
                using var pipe = NamedPipeServerStreamAcl.Create(Name, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security);
                phase = "waiting for client";
                await pipe.WaitForConnectionAsync(stop);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
                timeout.CancelAfter(TimeSpan.FromSeconds(90));
                phase = "reading request";
                var request = await ReadAsync<Request>(pipe, timeout.Token);
                phase = "identifying caller";
                var (administrator, authorized) = AuthorizeCaller(pipe, operatorSid);
                phase = "handling request";
                Reply reply;
                if (!authorized) reply = new(false, "VPN operator access required.");
                else if (request.Command == "prepare-setup")
                    reply = administrator ? controller.PrepareSetup() : new(false, "Administrator privileges required.");
                else if (request.Command == "setup")
                {
                    if (!administrator) reply = new(false, "Administrator privileges required.");
                    else if (backend.Enabled || !backend.GuardClear || backend.ProcessRunning || backend.CleanupPending)
                        reply = new(false, "Turn the VPN off before setup.");
                    else if (request.Profile == null || string.IsNullOrEmpty(request.Password))
                        reply = new(false, "Invalid VPN configuration.");
                    else
                    {
                        backend.Configure(request.Profile, request.Password);
                        reply = new(true, "VPN profile saved.");
                    }
                }
                else reply = request.Command switch
                {
                    "on" => controller.On(DateTimeOffset.UtcNow),
                    "off" => controller.Off(),
                    "status" => controller.Status(),
                    _ => new(false, "Unknown VPN command.")
                };
                phase = "sending reply";
                await WriteAsync(pipe, reply, timeout.Token);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
            catch (Exception e)
            {
                log($"Control request failed while {phase}: {e.GetType().Name} (0x{e.HResult:X8})");
                try { await Task.Delay(250, stop); }
                catch (OperationCanceledException) { break; }
            }
        }
    }

    private static (bool Administrator, bool Authorized) AuthorizeCaller(NamedPipeServerStream pipe, SecurityIdentifier? operatorSid)
    {
        // Capture only a query handle while impersonating. Load managed identity code under the service token.
        uint error = Native.CapturePipeClientToken(pipe.SafePipeHandle, out var token);
        using (token)
        {
            Native.Check(error);
            using var identity = new WindowsIdentity(token.DangerousGetHandle());
            bool administrator = identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            bool isOperator = operatorSid != null && identity.User is { } callerSid && callerSid.Equals(operatorSid);
            return (administrator, administrator || isOperator);
        }
    }

    // Never submit credentials or commands to an untrusted process that claimed the pipe name.
    private static void VerifyServer(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid)) throw new UnauthorizedAccessException();
        IntPtr manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) throw new UnauthorizedAccessException();
        try
        {
            IntPtr service = OpenService(manager, "WorkVPN", 4);
            if (service == IntPtr.Zero) throw new UnauthorizedAccessException();
            try
            {
                if (!QueryServiceStatusEx(service, 0, out var status, (uint)Marshal.SizeOf<ServiceStatus>(), out _) ||
                    status.Pid == 0 || status.Pid != pid || status.State != 4)
                    throw new UnauthorizedAccessException();
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus
    {
        public uint Type, State, Accepted, Error, SpecificError, Checkpoint, Wait, Pid, Flags;
    }
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatus status, uint size, out uint required);
    [DllImport("advapi32")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseServiceHandle(IntPtr handle);

    private static async Task<T> ReadAsync<T>(Stream stream, CancellationToken cancellation)
    {
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, cancellation);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxMessage) throw new InvalidDataException("Invalid request length");
        byte[] data = new byte[length];
        try
        {
            await stream.ReadExactlyAsync(data, cancellation);
            return JsonSerializer.Deserialize<T>(data) ?? throw new InvalidDataException("Invalid message");
        }
        finally { Array.Clear(data); }
    }

    private static async Task WriteAsync<T>(Stream stream, T value, CancellationToken cancellation)
    {
        var data = JsonSerializer.SerializeToUtf8Bytes(value);
        try
        {
            if (data.Length > MaxMessage) throw new InvalidDataException("Message too large");
            byte[] header = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(header, data.Length);
            await stream.WriteAsync(header, cancellation);
            await stream.WriteAsync(data, cancellation);
            await stream.FlushAsync(cancellation);
        }
        finally { Array.Clear(data); }
    }
}
