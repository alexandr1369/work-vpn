using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;

namespace WorkVpn;

[SupportedOSPlatform("windows")]
internal sealed class WindowsBackend(Settings settings, Action<string> log) : IVpnBackend, IDisposable
{
    private static string Engine => Path.Combine(AppContext.BaseDirectory, "engine", "openconnect.exe");
    private static string Script => Path.Combine(AppContext.BaseDirectory, "engine", "work-vpn-tunnel.js");
    private readonly ITunnelRoutes routeTable = new WindowsTunnelRoutes();
    private Profile? profile = settings.ReadProfile();
    private Process? process;
    private IntPtr job;
    private WintunLease? lease;
    private NetworkAttempt? attempt;
    private TunnelPlan? plan;
    private int tunnelReported;

    public bool Enabled { get => settings.Enabled; set => settings.Enabled = value; }
    public bool Configured => profile is { ManagedAdapter: true } && OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041) &&
        File.Exists(Engine) && File.Exists(Script) && File.Exists(WintunLease.Library);
    public bool CanEnable => profile is { } p && !CleanupPending && WintunLease.Inventory(p.AdapterId) == 0;
    public bool GuardArmed => profile != null && Native.Verify(IpValue(profile.Address), (ushort)profile.Endpoint.Port) == 0;
    public bool GuardClear => Native.IsClear() == 0;
    public bool ProcessRunning => process is { HasExited: false };
    public bool CleanupPending => File.Exists(Settings.CleanupPath);
    public string? CleanupProblem { get; private set; }

    public void Configure(Profile value, string password)
    {
        value.Validate();
        if (!value.ManagedAdapter || FindByName(value.AdapterName) != null ||
            (WintunLease.Inventory(value.AdapterId) & WintunLease.OwnDevice) != 0)
            throw new ArgumentException("The dedicated adapter could not be reserved.");
        settings.Save(value, password);
        profile = value;
    }

    public string? Underlay
    {
        get
        {
            if (profile == null || BestInterface(profile.Address) is not { } index) return null;
            var adapter = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n =>
                n.OperationalStatus == OperationalStatus.Up && n.Supports(NetworkInterfaceComponent.IPv4) &&
                n.GetIPProperties().GetIPv4Properties()?.Index == index);
            if (adapter == null || string.Equals(adapter.Name, attempt?.AdapterName ?? profile.AdapterName,
                StringComparison.OrdinalIgnoreCase)) return null;
            var ip = adapter.GetIPProperties();
            string addresses = string.Join(",", ip.UnicastAddresses.Where(a => UsableIPv4(a.Address)).Select(a => a.Address.ToString()).Order());
            string gateways = string.Join(",", ip.GatewayAddresses.Select(a => a.Address.ToString()).Order());
            return addresses.Length == 0 ? null : adapter.Id + "/" + addresses + "/" + gateways;
        }
    }

    public TunnelIdentity? ConnectedTunnel
    {
        get
        {
            if (!ProcessRunning || Volatile.Read(ref tunnelReported) == 0 || profile is not { } p ||
                attempt is not { } current || plan is not { } active || IsLost(current)) return null;
            var adapter = FindAdapter(current);
            if (adapter?.OperationalStatus != OperationalStatus.Up || Underlay == null) return null;
            var addresses = adapter.GetIPProperties().UnicastAddresses.Where(a => UsableIPv4(a.Address)).ToArray();
            if (addresses.Length != 1 || !addresses[0].Address.Equals(active.Address) ||
                addresses[0].DuplicateAddressDetectionState != DuplicateAddressDetectionState.Preferred) return null;
            if (active.Dns.Concat(RouteProbes).Where(address => !address.Equals(p.Address))
                .Any(address => BestInterface(address) != current.Index)) return null;
            if (current.Routes.Length == 0 || current.Routes.Any(route => !route.Committed || routeTable.Inspect(route.Route) != RouteMatch.Exact))
                return null;
            return new(current.Luid, IpValue(active.Address));
        }
    }

    private static readonly IPAddress[] RouteProbes = [IPAddress.Parse("1.1.1.1"), IPAddress.Parse("198.51.100.1")];

    public void Arm()
    {
        var p = profile ?? throw new InvalidOperationException();
        Native.Check(Native.Arm(IpValue(p.Address), (ushort)p.Endpoint.Port));
    }
    public void Seal() => Native.Check(Native.Seal());
    public void Permit(TunnelIdentity tunnel) => Native.Check(Native.Permit(tunnel.Luid, tunnel.Address));
    public bool PermitVerified(TunnelIdentity tunnel) => Native.VerifyPermit(tunnel.Luid, tunnel.Address) == 0;
    public void Disarm() => Native.Check(Native.Disarm());

    public void Start()
    {
        var p = profile ?? throw new InvalidOperationException();
        if (!Configured || !GuardArmed || !CanEnable)
            throw new InvalidOperationException("The dedicated Wintun adapter cannot be provisioned safely.");
        var password = settings.Password();
        var passwordEncoding = OpenConnectPasswordInput.SelectEncoding(password, (int)Native.GetACP());
        if (passwordEncoding == null)
        {
            log("OpenConnect authentication: the bundled Windows engine cannot encode the password characters.");
            throw new InvalidOperationException("The password cannot be represented in a supported Windows code page.");
        }
        // A removed device can leave its name in IP Helper. Never reuse that name.
        Guid instance = FindByName(p.AdapterName) == null ? p.AdapterId : Guid.NewGuid();
        string name = Profile.ManagedName(instance);
        if (FindByName(name) != null)
            throw new InvalidOperationException("The selected Wintun adapter name is in use.");
        SaveAttempt(new(3, instance, Guid.Empty, 0, 0, Guid.NewGuid(), [], p.AdapterId));
        lease = new WintunLease(instance, name);

        var adapter = FindByName(name) ?? throw new InvalidOperationException("Wintun adapter missing.");
        ulong luid = lease.Luid;
        if (!Guid.TryParse(adapter.Id, out Guid adapterId) || adapterId != lease.InterfaceId ||
            ConvertInterfaceLuidToIndex(in luid, out uint index) != 0 || index is 0 or > int.MaxValue ||
            WintunLease.Inventory(instance) != WintunLease.OwnDevice)
            throw new InvalidOperationException("Wintun adapter identity could not be verified.");
        SaveAttempt(attempt! with { Adapter = adapterId, Luid = luid, Index = (int)index });
        if (!RoutesClear(attempt!)) throw new InvalidOperationException("The dedicated adapter already has routes.");

        Volatile.Write(ref tunnelReported, 0);
        var info = new ProcessStartInfo(Engine)
        {
            WorkingDirectory = Path.GetDirectoryName(Engine)!,
            UseShellExecute = false, CreateNoWindow = false, WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = passwordEncoding
        };
        info.Environment["LC_ALL"] = "." + passwordEncoding.CodePage.ToString(System.Globalization.CultureInfo.InvariantCulture);
        info.Environment["LANGUAGE"] = "C";
        info.Environment["WORKVPN_TUNNEL_PLAN"] = PlanPath(attempt!);
        foreach (var argument in new[] { "--protocol=anyconnect", "--non-inter", "--passwd-on-stdin",
            "--no-dtls", "--no-proxy", "--disable-ipv6", "--reconnect-timeout=5", "--user=" + p.Username,
            "--interface=" + name, "--script=" + Script,
            "--resolve=" + p.Endpoint.Host + ":" + p.Gateway })
            info.ArgumentList.Add(argument);
        if (p.CertificatePin != null) info.ArgumentList.Add("--servercert=" + p.CertificatePin);
        if (p.AuthGroup != null) info.ArgumentList.Add("--authgroup=" + p.AuthGroup);
        info.ArgumentList.Add(p.Server);
        var child = new Process { StartInfo = info };
        var reportedDiagnostics = new HashSet<string>();
        void ReportDiagnostic(string message)
        {
            lock (reportedDiagnostics)
            {
                if (reportedDiagnostics.Add(message)) log(message);
            }
        }
        child.OutputDataReceived += (_, e) => Inspect(e.Data, ReportDiagnostic);
        child.ErrorDataReceived += (_, e) => Inspect(e.Data, ReportDiagnostic);
        try { if (!child.Start()) throw new InvalidOperationException(); }
        catch { child.Dispose(); throw; }
        process = child;
        job = Native.CreateProcessJob(child.Handle);
        child.BeginOutputReadLine();
        child.BeginErrorReadLine();
        child.StandardInput.WriteLine(password);
        child.StandardInput.Close();
    }

    public void PrepareTunnel()
    {
        if (plan != null || attempt is not { } current || profile is not { } p ||
            Volatile.Read(ref tunnelReported) == 0 || IsLost(current) || !File.Exists(PlanPath(current))) return;
        if (lease == null || FindAdapter(current) == null || WintunLease.Inventory(current.Instance) != WintunLease.OwnDevice)
            throw new InvalidOperationException("Wintun adapter identity changed.");

        var pending = TunnelPlan.Read(PlanPath(current), current.Index, p.Address);
        var adapter = current.Adapter;
        Native.Check(Native.ConfigureAdapter(in adapter, current.Luid, IpValue(pending.Address), pending.Mtu,
            string.Join(",", pending.Dns.Select(address => address.ToString()))));
        var destinations = Ipv4Prefix.ExceptHost(IpValue(p.Address))
            .Concat(pending.Dns.Select(dns => new Ipv4Prefix(IpValue(dns), 32))).Distinct();
        uint metric = (uint)RandomNumberGenerator.GetInt32(32, 512);
        var routes = destinations.Select(destination => new OwnedRoute(new(adapter, current.Luid, destination), metric));
        Ownership(current).Add(current.Routes.ToList(), routes);
        plan = pending;
        log("Work VPN adapter routes configured");
    }

    private void Inspect(string? line, Action<string> reportDiagnostic)
    {
        if (line == null) return;
        if (line.StartsWith("Configured as ", StringComparison.Ordinal) && line.Contains(" connected and ", StringComparison.Ordinal))
            Volatile.Write(ref tunnelReported, 1);
        else if (line.Contains("reconnect", StringComparison.OrdinalIgnoreCase) || line.Contains("Disconnected", StringComparison.OrdinalIgnoreCase))
            Volatile.Write(ref tunnelReported, 0);
        if (OpenConnectDiagnostics.Classify(line) is { } message)
            reportDiagnostic(message);
    }

    public bool StopAndClean()
    {
        CleanupProblem = null;
        Volatile.Write(ref tunnelReported, 0);
        plan = null;
        if (process != null)
        {
            if (!process.HasExited)
            {
                RequestEngineStop(process.Id);
                if (!process.WaitForExit(3000))
                {
                    process.Kill(true);
                    if (!process.WaitForExit(5000)) return CleanupBlocked("The Work VPN engine did not stop.");
                }
            }
            log("OpenConnect exited (" + process.ExitCode + ")");
            process.Dispose();
            process = null;
        }
        if (job != IntPtr.Zero) { Native.CloseHandle(job); job = IntPtr.Zero; }
        if (!CleanupPending)
            return lease == null || CleanupBlocked("An adapter handle remains without a cleanup journal.");
        NetworkAttempt? current;
        try { current = JsonSerializer.Deserialize<NetworkAttempt>(File.ReadAllText(Settings.CleanupPath)); }
        catch (JsonException) { return CleanupBlocked("The Work VPN cleanup journal is not valid JSON."); }
        if (current == null || current.Schema is not (2 or 3))
            return CleanupBlocked("The Work VPN cleanup journal schema is unsupported.");
        if (profile is not { } p || !current.OwnedBy(p.AdapterId))
            return CleanupBlocked("The cleanup journal owner does not match the saved Work VPN profile.");
        if (!current.IsValid(p.AdapterId))
            return CleanupBlocked("The cleanup journal contains invalid adapter or route ownership metadata.");

        CleanupProblem = "The Wintun device inventory could not be read.";
        uint devices = WintunLease.Inventory(current.Instance);
        bool ownDeviceExists = (devices & WintunLease.OwnDevice) != 0;
        if (ownDeviceExists)
        {
            if ((devices & WintunLease.ForeignDevice) != 0)
                return CleanupBlocked("The Work VPN adapter is still present alongside another Wintun adapter.");
            CleanupProblem = "The Work VPN adapter identity could not be verified.";
            if (current.Adapter == Guid.Empty)
            {
                // Only a live handle can resolve a failed reservation before the identity was saved.
                var existing = FindByName(current.AdapterName);
                if (lease == null || (existing != null && (!Guid.TryParse(existing.Id, out var id) || id != lease.InterfaceId)))
                    return CleanupBlocked("The unrecorded Work VPN adapter cannot be matched to a live handle.");
            }
            else
            {
                if (FindAdapter(current) == null) return false;
                CleanupProblem = "A route on the Work VPN adapter does not match its recorded ownership.";
                if (!Ownership(current).Clear(current.Routes.ToList()) || !RoutesClear(current)) return false;
            }

            CleanupProblem = "The verified Work VPN adapter could not be removed.";
            if (lease != null)
            {
                lease.Dispose();
                lease = null;
            }
            else
            {
                var instance = current.Instance;
                Native.Check(Native.RemoveWintun(in instance));
            }
        }
        else if (lease != null)
        {
            // The OS already removed the private device. Close the stale handle only if Wintun
            // cannot run its orphan scan against another VPN's devices.
            if ((devices & WintunLease.ForeignDevice) != 0)
                return CleanupBlocked("A stale adapter handle cannot be closed while another Wintun adapter is present.");
            lease.Dispose();
            lease = null;
        }
        CleanupProblem = "The Wintun device inventory could not be rechecked.";
        if ((WintunLease.Inventory(current.Instance) & WintunLease.OwnDevice) != 0)
            return CleanupBlocked("SetupAPI still lists the Work VPN adapter.");
        if (current.Adapter != Guid.Empty)
        {
            var adapter = current.Adapter;
            var error = Native.RetiredAdapterClear(in adapter, current.Luid, out var check);
            if (error != 0)
                return CleanupBlocked($"Could not read the retired adapter's {check} (Win32 {error}).");
            if (check == RetiredAdapterCheck.LuidReassigned)
            {
                if (current.Routes.Length != 0)
                    return CleanupBlocked("The interface LUID was reassigned and the journal still has route claims. Their ownership cannot be verified.");
                log("The retired Work VPN interface LUID was reassigned. The replacement interface was left untouched.");
            }
            else if (check != RetiredAdapterCheck.Clear)
                return CleanupBlocked(check switch
                {
                    RetiredAdapterCheck.IdentityConflict => "The saved interface GUID or LUID belongs to a different interface.",
                    RetiredAdapterCheck.InterfaceStillPresent => "The retired Work VPN interface is still active.",
                    RetiredAdapterCheck.AddressStillPresent => "An address remains on the retired interface LUID.",
                    RetiredAdapterCheck.RouteStillPresent => "A route remains on the retired interface LUID.",
                    _ => "The retired interface could not be verified."
                });
        }
        else
        {
            CleanupProblem = "An interface with the reserved Work VPN name could not be ruled out.";
            if (FindByName(current.AdapterName) != null) return false;
        }

        CleanupProblem = "The verified Work VPN cleanup could not be recorded.";
        File.Delete(PlanPath(current));
        File.Delete(PlanPath(current) + ".part");
        File.Delete(PlanPath(current) + ".lost");
        File.Delete(Settings.CleanupPath);
        attempt = null;
        CleanupProblem = null;
        log("Work VPN adapter and network records cleared");
        return true;
    }

    private bool CleanupBlocked(string reason)
    {
        CleanupProblem = reason;
        return false;
    }

    private void RequestEngineStop(int pid)
    {
        // Keep the service detached from the engine console while a helper sends Ctrl+C.
        var startInfo = new ProcessStartInfo(Environment.ProcessPath!)
        {
            UseShellExecute = false,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add("stop-engine");
        startInfo.ArgumentList.Add(pid.ToString(System.Globalization.CultureInfo.InvariantCulture));
        try
        {
            using var helper = Process.Start(startInfo);
            if (helper != null && !helper.WaitForExit(5000))
                helper.Kill();
        }
        catch (Exception error) when (error is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            log("OpenConnect stop helper failed: " + error.GetType().Name);
        }
    }

    private RouteOwnership Ownership(NetworkAttempt current) => new(routeTable, routes => SaveAttempt(current with { Routes = routes }));
    private static bool RoutesClear(NetworkAttempt current)
    {
        var adapter = current.Adapter;
        Native.Check(Native.AdapterRoutesClear(in adapter, current.Luid, out uint clear));
        return clear != 0;
    }

    private void SaveAttempt(NetworkAttempt value)
    {
        Settings.WriteAtomic(Settings.CleanupPath, JsonSerializer.SerializeToUtf8Bytes(value));
        attempt = value;
    }

    private NetworkInterface? FindAdapter(NetworkAttempt current)
    {
        var adapter = FindByName(current.AdapterName);
        if (adapter == null || !Guid.TryParse(adapter.Id, out Guid actual) || actual != current.Adapter)
            return null;
        // Windows retains interface identity while IPv4 properties may be unavailable during device removal.
        return ConvertInterfaceGuidToLuid(in actual, out ulong luid) == 0 && luid == current.Luid &&
            ConvertInterfaceLuidToIndex(in luid, out uint index) == 0 && index == (uint)current.Index
            ? adapter : null;
    }

    private static NetworkInterface? FindByName(string name) => NetworkInterface.GetAllNetworkInterfaces()
        .SingleOrDefault(adapter => string.Equals(adapter.Name, name, StringComparison.OrdinalIgnoreCase));

    private static string PlanPath(NetworkAttempt current) => Path.Combine(Settings.Root, "plan-" + current.Token.ToString("N") + ".txt");
    private static bool IsLost(NetworkAttempt current) => File.Exists(PlanPath(current) + ".lost");
    private static bool UsableIPv4(IPAddress ip) => ip.AddressFamily == AddressFamily.InterNetwork &&
        !IPAddress.IsLoopback(ip) && ip.GetAddressBytes()[0] is > 0 and < 224 && ip.GetAddressBytes()[0..2] is not [169, 254];
    private static uint IpValue(IPAddress ip) => BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
    private static int? BestInterface(IPAddress ip) => GetBestInterface(BitConverter.ToUInt32(ip.GetAddressBytes()), out uint index) == 0 ? (int)index : null;
    [DllImport("iphlpapi.dll")] private static extern uint GetBestInterface(uint address, out uint index);
    [DllImport("iphlpapi.dll")] private static extern uint ConvertInterfaceGuidToLuid(in Guid guid, out ulong luid);
    [DllImport("iphlpapi.dll")] private static extern uint ConvertInterfaceLuidToIndex(in ulong luid, out uint index);

    private sealed record NetworkAttempt(int Schema, Guid Instance, Guid Adapter, ulong Luid, int Index, Guid Token,
        RouteClaim[] Routes, Guid Owner = default)
    {
        internal string AdapterName => Profile.ManagedName(Instance);

        internal bool OwnedBy(Guid owner) =>
            owner != Guid.Empty && Instance != Guid.Empty &&
            ((Schema == 2 && Instance == owner) || (Schema == 3 && Owner == owner));

        internal bool IsValid(Guid owner) =>
            OwnedBy(owner) &&
            Token != Guid.Empty && Routes != null &&
            (Adapter == Guid.Empty ? Luid == 0 && Index == 0 && Routes.Length == 0 : Luid != 0 && Index > 0) &&
            Routes.All(item => item.Route.Key.Adapter == Adapter && item.Route.Key.Luid == Luid &&
                item.Route.Key.Destination.Length is > 0 and <= 32 && item.Route.Metric is >= 32 and < 512);
    }

    private sealed record TunnelPlan(IPAddress Address, IPAddress[] Dns, uint Mtu)
    {
        internal static TunnelPlan Read(string path, int index, IPAddress gateway)
        {
            if (new FileInfo(path).Length > 4096) throw new InvalidDataException("Unexpected tunnel parameter length.");
            string[] lines = File.ReadAllLines(path);
            if (lines.Length != 4 || !int.TryParse(lines[0], out int interfaceIndex) || interfaceIndex != index ||
                (lines[3].Length != 0 && (!uint.TryParse(lines[3], out uint value) || value is < 576 or > 65535)))
                throw new InvalidDataException("Invalid tunnel parameters.");
            var address = ReadAddress(lines[1], gateway);
            var dns = lines[2].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
                .Select(item => ReadAddress(item, gateway)).Distinct().ToArray();
            if (dns.Length > 16) throw new InvalidDataException("Too many tunnel DNS addresses.");
            return new(address, dns, lines[3].Length == 0 ? 0 : uint.Parse(lines[3]));
        }

        private static IPAddress ReadAddress(string value, IPAddress gateway)
        {
            if (!IPAddress.TryParse(value, out var address) || address.ToString() != value || !UsableIPv4(address) || address.Equals(gateway))
                throw new InvalidDataException("Invalid tunnel IPv4 address.");
            return address;
        }
    }

    public void Dispose()
    {
        try { Seal(); } catch { }
        if (job != IntPtr.Zero) { Native.CloseHandle(job); job = IntPtr.Zero; }
        process?.Dispose();
    }
}
