using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace WorkVpn;

[SupportedOSPlatform("windows")]
internal static class OfflineRecovery
{
    internal static Reply Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException();
        var installPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WorkVPN");
        if (!string.Equals(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory), installPath, StringComparison.OrdinalIgnoreCase))
            return new(false, "Recover OFF from the installed Work VPN executable.");
        if (!ControlPipe.ServiceIsStopped())
            return new(false, "Stop the WorkVPN service before recovering OFF.");

        InstallDirectory.Verify();
        string engine = Path.Combine(AppContext.BaseDirectory, "engine", "openconnect.exe");
        var engines = Process.GetProcessesByName("openconnect");
        try
        {
            if (engines.Any(process => string.Equals(process.MainModule?.FileName, engine, StringComparison.OrdinalIgnoreCase)))
                return new(false, "Work VPN OpenConnect is still running.");
        }
        finally { foreach (var process in engines) process.Dispose(); }

        var settings = new Settings();
        using var backend = new WindowsBackend(settings, ServiceHost.Log);
        return new Controller(backend, ServiceHost.Log).EmergencyOff(() =>
            backend.CleanupPending ||
            settings.ReadProfile() is not { ManagedAdapter: true } profile ||
            WintunLease.Inventory(profile.AdapterId) == 0);
    }
}
