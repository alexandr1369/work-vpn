using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace WorkVpn;

internal static class Program
{
    private const string Usage = """
        Usage: work-vpn [on|off|status|setup|recover-off]

          on      Enable the VPN and autostart (default).
          off     Disable the VPN, kill switch, and autostart.
          status  Show the VPN and kill switch status.
          setup   Configure a VPN profile (administrator).
          prepare-setup  Complete pending cleanup while Work VPN is OFF (administrator).
          recover-off  Recover OFF with the WorkVPN service stopped (administrator).
        """;

    public static async Task<int> Main(string[] args)
    {
        if (OperatingSystem.IsWindows() && args is ["stop-engine", var pid] && int.TryParse(pid, out int enginePid))
            return StopEngine(enginePid);

        string command = args.Length == 0 ? "on" : args[0];
        if (args.Length > 1 || command is not ("on" or "off" or "status" or "setup" or
            "service" or "prepare-install" or "prepare-setup" or "recover-off" or "help" or "--help" or "-h"))
        {
            Console.Error.WriteLine(Usage);
            return 2;
        }
        if (command is "help" or "--help" or "-h")
        {
            Console.WriteLine(Usage);
            return 0;
        }
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("This command requires Windows.");
            return 1;
        }
        return await RunWindows(command);
    }

    [SupportedOSPlatform("windows")]
    private static int StopEngine(int pid)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem || pid <= 0) return 1;
        try
        {
            using var engine = Process.GetProcessById(pid);
            string expected = Path.Combine(AppContext.BaseDirectory, "engine", "openconnect.exe");
            if (!string.Equals(engine.MainModule?.FileName, expected, StringComparison.OrdinalIgnoreCase))
                return 1;
            return Native.RequestConsoleStop(engine.Id) == 0 ? 0 : 1;
        }
        catch (Exception)
        {
            return 1;
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task<int> RunWindows(string command)
    {
        if (command == "service") return ServiceHost.Run();
        try
        {
            if (command == "prepare-install")
            {
                InstallDirectory.Prepare();
                if (new Settings().Enabled)
                {
                    Console.Error.WriteLine("Work VPN is enabled. Turn Work VPN off before updating.");
                    return 1;
                }
                return 0;
            }
            var reply = command == "recover-off"
                ? OfflineRecovery.Run()
                : await ControlPipe.SendAsync(command == "setup" ? ConfigurationPrompt.Read() : new Request(command));
            (reply.Success ? Console.Out : Console.Error).WriteLine(reply.Message);
            return reply.Success ? 0 : 1;
        }
        catch (UnauthorizedAccessException)
        {
            Console.Error.WriteLine("Administrator or VPN operator access required.");
        }
        catch (TimeoutException)
        {
            Console.Error.WriteLine("VPN service unavailable.");
        }
        catch (ArgumentException)
        {
            Console.Error.WriteLine("Invalid VPN configuration.");
        }
        catch (Exception)
        {
            Console.Error.WriteLine(Messages.OperationFailed);
        }
        return 1;
    }
}
