using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace WorkVpn;

[SupportedOSPlatform("windows")]
internal static class ServiceHost
{
    const string Name = "WorkVPN";
    private static readonly CancellationTokenSource Stop = new();
    private static int resumed;
    private static IntPtr statusHandle;
    private static readonly object logLock = new();
    private static readonly ServiceMain MainCallback = MainService;
    private static readonly Handler ControlCallback = Handle;

    public static int Run()
    {
        var table = new ServiceEntry[] { new() { Name = Name, Callback = MainCallback }, new() };
        return StartServiceCtrlDispatcher(table) ? 0 : Marshal.GetLastWin32Error();
    }

    private static void MainService(int argc, IntPtr argv)
    {
        statusHandle = RegisterServiceCtrlHandlerEx(Name, ControlCallback, IntPtr.Zero);
        if (statusHandle == IntPtr.Zero) return;
        SetState(2, 0, 10000);
        Controller? controller = null;
        try
        {
            // The MSI creates this directory with System/Administrators-only write access.
            InstallDirectory.Verify();
            var settings = new Settings();
            using var backend = new WindowsBackend(settings, Log);
            controller = new Controller(backend, Log);
            Log("Service started");
            SetState(4, 0, 0);
            var server = ControlPipe.ListenAsync(settings, controller, backend, Log, Stop.Token);
            while (!Stop.IsCancellationRequested)
            {
                if (Interlocked.Exchange(ref resumed, 0) != 0)
                    controller.NetworkResumed(DateTimeOffset.UtcNow);
                controller.Tick(DateTimeOffset.UtcNow);
                if (Stop.Token.WaitHandle.WaitOne(1000)) break;
            }
            SetState(3, 0, 30000);
            controller.StopService();
            server.GetAwaiter().GetResult();
            Log("Service stopped");
            SetState(1, 0, 0);
        }
        catch (Exception e)
        {
            Log("Service error: " + e.GetType().Name);
            Stop.Cancel();
            controller?.StopService();
            SetState(1, 1, 0);
        }
    }

    private static uint Handle(uint control, uint eventType, IntPtr eventData, IntPtr context)
    {
        if (control is 1 or 5)
        {
            SetState(3, 0, 30000);
            Stop.Cancel();
        }
        else if (control == 13 && eventType is 7 or 18)
            Interlocked.Exchange(ref resumed, 1);
        return 0;
    }

    private static void SetState(uint state, uint error, uint wait)
    {
        var value = new Status
        {
            Type = 0x10, State = state, Accepted = state == 4 ? 1u | 4u | 0x40u : 0,
            Error = error, Checkpoint = wait > 0 ? 1u : 0, WaitHint = wait
        };
        SetServiceStatus(statusHandle, ref value);
    }

    internal static void Log(string message)
    {
        lock (logLock)
        {
            try
            {
                string path = Path.Combine(Settings.Root, "events.log");
                if (File.Exists(path) && new FileInfo(path).Length >= 2 * 1024 * 1024)
                    File.Move(path, path + ".1", true);
                File.AppendAllText(path, DateTimeOffset.UtcNow.ToString("O") + " " + message + Environment.NewLine);
            }
            catch { /* Logging must never disable the guard. */ }
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void ServiceMain(int argc, IntPtr argv);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate uint Handler(uint control, uint type, IntPtr data, IntPtr context);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct ServiceEntry
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? Name;
        public ServiceMain? Callback;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Status
    {
        public uint Type, State, Accepted, Error, ServiceError, Checkpoint, WaitHint;
    }
    [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool StartServiceCtrlDispatcher([In] ServiceEntry[] table);
    [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerEx(string name, Handler handler, IntPtr context);
    [DllImport("advapi32", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetServiceStatus(IntPtr handle, ref Status status);
}
