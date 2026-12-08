using System.Net.NetworkInformation;
using WorkVpn;

var epoch = DateTimeOffset.UnixEpoch;
int passed = 0;
void Require(bool condition, string message) { if (!condition) throw new Exception(message); }
void Test(string name, Action<Fake, Controller> test)
{
    var backend = new Fake();
    var controller = new Controller(backend, _ => { });
    test(backend, controller);
    passed++;
    Console.WriteLine("PASS " + name);
}
void Start(Fake b, Controller c)
{
    Require(c.On(epoch).Success, "on");
    c.Tick(epoch);
    c.Tick(epoch.AddSeconds(9));
    Require(b.ProcessRunning && b.GuardArmed, "start under guard");
}
void Connect(Fake b, Controller c)
{
    Start(b, c);
    b.ConnectedTunnel = new(101, 123);
    c.Tick(epoch.AddSeconds(10));
    Require(c.Status().Message == Messages.Connected, "connected");
}

Test("off by default", (b,c) => {
    c.Tick(epoch);
    Require(c.Status().Message == Messages.Off && b.Calls.Count == 0, "inactive");
});
Test("on installs protection before starting, waits for stable network", (b,c) => {
    Require(c.On(epoch).Message == Messages.Connecting, "on");
    c.Tick(epoch);
    c.Tick(epoch.AddSeconds(8));
    Require(b.GuardArmed && !b.ProcessRunning && c.Status().Message == Messages.Waiting, "waiting");
    c.Tick(epoch.AddSeconds(9));
    Require(b.Calls.IndexOf("arm") < b.Calls.IndexOf("start"), "order");
});
Test("no route at startup and delayed network", (b,c) => {
    b.Underlay = null;
    c.On(epoch);
    c.Tick(epoch);
    c.Tick(epoch.AddHours(1));
    Require(!b.ProcessRunning, "blocked while offline");
    b.Underlay = "wifi";
    c.Tick(epoch.AddHours(1));
    c.Tick(epoch.AddHours(1).AddSeconds(9));
    Require(b.ProcessRunning, "network recovered");
});
Test("connected only when verified tunnel is permitted", (b,c) => {
    Connect(b,c);
    Require(b.Allowed == b.ConnectedTunnel, "exact tunnel");
    b.ConnectedTunnel = null;
    Require(c.Status().Message == Messages.Waiting, "stale status");
    c.Tick(epoch.AddSeconds(11));
    Require(b.Allowed == null && b.GuardArmed, "sealed");
});
Test("401 or process exit retries after five seconds", (b,c) => {
    Start(b,c);
    b.ProcessRunning = false;
    c.Tick(epoch.AddSeconds(10));
    c.Tick(epoch.AddSeconds(14));
    Require(!b.ProcessRunning && b.GuardArmed, "retry delay");
    c.Tick(epoch.AddSeconds(15));
    Require(b.ProcessRunning && b.Starts == 2, "retried");
});
Test("retries continue indefinitely", (b,c) => {
    Start(b,c);
    for (int i=0;i<20;i++) {
        b.ProcessRunning = false;
        var now = epoch.AddSeconds(10 + i * 6);
        c.Tick(now);
        c.Tick(now.AddSeconds(5));
        Require(b.ProcessRunning && b.GuardArmed, "retry " + i);
    }
    Require(b.Starts == 21, "all retries");
});
Test("Wi-Fi loss and return", (b,c) => {
    Connect(b,c);
    b.Underlay = null;
    c.Tick(epoch.AddSeconds(11));
    Require(!b.ProcessRunning && b.Allowed == null && b.GuardArmed, "sealed");
    b.Underlay = "wifi";
    c.Tick(epoch.AddSeconds(20));
    c.Tick(epoch.AddSeconds(29));
    Require(b.ProcessRunning, "reconnected");
});
Test("network change while connected", (b,c) => {
    Connect(b,c);
    b.Underlay = "ethernet";
    c.Tick(epoch.AddSeconds(11));
    Require(!b.ProcessRunning && b.Allowed == null, "sealed");
    c.Tick(epoch.AddSeconds(20));
    Require(b.ProcessRunning && b.GuardArmed, "new route");
});
Test("resume seals and retries", (b,c) => {
    Connect(b,c);
    c.NetworkResumed(epoch.AddMinutes(1));
    Require(!b.ProcessRunning && b.GuardArmed && b.Allowed == null, "resume");
});
Test("service stop preserves mode and protection", (b,c) => {
    Connect(b,c);
    c.StopService();
    Require(b.Enabled && b.GuardArmed && b.Allowed == null && !b.ProcessRunning, "shutdown");
});
Test("boot restores enabled mode", (b,c) => {
    b.Enabled = true;
    b.GuardArmed = true;
    c.Tick(epoch);
    c.Tick(epoch.AddSeconds(9));
    Require(b.ProcessRunning, "boot retry");
});
Test("off cleans before removing protection", (b,c) => {
    Connect(b,c);
    Require(c.Off().Message == Messages.Shutdown, "off");
    Require(!b.Enabled && !b.GuardArmed && !b.ProcessRunning, "off state");
    Require(b.Calls.LastIndexOf("clean") < b.Calls.LastIndexOf("disarm"), "order");
});
Test("failed cleanup keeps protection and converges automatically", (b,c) => {
    Connect(b,c);
    b.CleanupOk = false;
    Require(!c.Off().Success && b.GuardArmed && !b.Enabled, "partial");
    b.CleanupOk = true;
    c.Tick(epoch.AddSeconds(15));
    Require(!b.GuardArmed && c.Status().Message == Messages.Off, "auto cleanup");
});
Test("guard failure never reports success", (b,c) => {
    b.ArmOk = false;
    Require(!c.On(epoch).Success && !b.ProcessRunning, "arm failed");
    c.Tick(epoch.AddSeconds(20));
    Require(!b.ProcessRunning && !c.Status().Success, "fail closed status");
});
Test("missing profile", (b,c) => {
    b.Configured = false;
    Require(c.On(epoch).Message == Messages.NotConfigured && !b.Enabled, "missing profile");
});
Test("server handshake stalls and times out", (b,c) => {
    Start(b,c);
    c.Tick(epoch.AddSeconds(69));
    Require(!b.ProcessRunning && b.GuardArmed, "stalled attempt stopped");
    c.Tick(epoch.AddSeconds(74));
    Require(b.Starts == 2 && b.ProcessRunning, "retry after timeout");
});
Test("lost guard never reports connected", (b,c) => {
    Connect(b,c);
    b.GuardArmed = false;
    b.ArmOk = false;
    Require(!c.Status().Success, "unknown protection");
    c.Tick(epoch.AddSeconds(11));
    Require(!c.Status().Success && b.Allowed == null, "sealed");
});
Test("interrupted off resumes cleanup", (b,c) => {
    b.CleanupPending = true;
    c.Tick(epoch);
    Require(!b.CleanupPending && c.Status().Message == Messages.Off, "cleanup recovered");
});
Test("setup completes pending cleanup in one request while OFF", (b,c) => {
    b.CleanupPending = true;
    Require(c.Status().Message == Messages.FiltersOffCleanupPending, "reproduce setup preflight failure");
    Require(c.PrepareSetup() == new Reply(true, Messages.Off), "setup confirmed OFF");
    Require(b.Configured && !b.Enabled && !b.CleanupPending && b.Starts == 0 && !b.Calls.Contains("arm"),
        "profile retained without starting or arming the VPN");
});
Test("setup reports unconfirmed ownership and leaves the journal pending", (b,c) => {
    b.CleanupPending = true;
    b.CleanupOk = false;
    b.CleanupProblem = "The saved interface GUID or LUID belongs to a different interface.";
    var status = c.PrepareSetup();
    Require(!status.Success && status.Message.Contains(b.CleanupProblem), "exact ownership failure");
    Require(b.CleanupPending && !b.Calls.Contains("disarm"), "cleanup did not continue after failed verification");
});
Test("setup refuses to act on an enabled tunnel", (b,c) => {
    Connect(b,c);
    int calls = b.Calls.Count;
    Require(!c.PrepareSetup().Success && b.Enabled && b.GuardArmed && b.Calls.Count == calls, "active VPN unchanged");
});
Test("setup reports the native code when pending cleanup throws", (b,c) => {
    b.CleanupPending = true;
    b.CleanupError = new System.ComponentModel.Win32Exception(87);
    var status = c.PrepareSetup();
    Require(!status.Success && status.Message.Contains("Win32 87"), "native error exposed");
    Require(b.CleanupPending && !b.Calls.Contains("disarm"), "journal and protection unchanged");
});
Test("changed tunnel identity revokes old permit", (b,c) => {
    Connect(b,c);
    b.ConnectedTunnel = new(102, 124);
    c.Tick(epoch.AddSeconds(11));
    Require(b.Allowed == b.ConnectedTunnel && b.Calls.LastIndexOf("seal") < b.Calls.LastIndexOf("permit"), "permit renewed");
});
Test("switch off twice is idempotent", (b,c) => {
    Connect(b,c);
    Require(c.Off().Success && c.Off().Success && c.Status().Message == Messages.Off, "off twice");
});
Test("concurrent on/off are serialized", (b,c) => {
    Connect(b,c);
    Parallel.Invoke(() => c.Off(), () => c.On(epoch.AddSeconds(20)));
    Require(b.Enabled == b.GuardArmed && (!b.ProcessRunning || b.GuardArmed), "consistent");
});
Test("an unverified permit is revoked immediately and retried", (b,c) => {
    Start(b,c);
    b.ConnectedTunnel = new(101, 123);
    b.VerifyPermitOk = false;
    c.Tick(epoch.AddSeconds(10));
    Require(b.Allowed == null && b.GuardArmed && !b.ProcessRunning, "unverified permit must be revoked");
    Require(c.State == VpnState.ProtectionUnknown, "failed verification is visible");
    c.Tick(epoch.AddSeconds(14));
    Require(!b.ProcessRunning, "retry delay");
    b.VerifyPermitOk = true;
    c.Tick(epoch.AddSeconds(15));
    b.ConnectedTunnel = new(101, 123);
    c.Tick(epoch.AddSeconds(16));
    Require(c.Status().Message == Messages.Connected, "verified retry succeeds");
});
Test("foreign Wintun preflight refuses activation while OFF", (b,c) => {
    b.CanEnable = false;
    Require(c.On(epoch).Message == Messages.AdapterConflict, "specific preflight error");
    Require(!b.Enabled && b.GuardClear && b.Calls.Count == 0, "preflight cannot arm WFP");
});
Test("normal OFF keeps protection if adapter enumeration throws", (b,c) => {
    Connect(b,c);
    b.CleanupError = new NetworkInformationException(87);
    Require(c.Off().Message == Messages.ProtectionUnknown, "known ordinary OFF result");
    Require(b.GuardArmed && !b.Calls.Contains("disarm"), "ordinary OFF did not disarm on failed cleanup");
});

Test("emergency OFF removes filters and reports failed network enumeration", (b,c) => {
    Connect(b,c);
    b.CleanupError = new NetworkInformationException(87);
    var reply = c.EmergencyOff(() => true);
    Require(!reply.Success && reply.Message == Messages.EmergencyFiltersCleared, "partial result");
    Require(!b.Enabled && b.GuardClear, "explicit recovery persisted OFF and cleared filters");
});

Test("status reports verified filter removal while cleanup is pending", (b,c) => {
    Connect(b,c);
    b.CleanupOk = false;
    var recovery = c.EmergencyOff(() => true);
    Require(!recovery.Success && b.GuardClear && !b.ProcessRunning && b.CleanupPending, "partial recovery");
    var pending = c.Status();
    Require(!pending.Success && pending.Message == Messages.FiltersOffCleanupPending, "accurate pending status");
    b.CleanupOk = true;
    c.Tick(epoch.AddSeconds(12));
    var clean = c.Status();
    Require(clean.Success && clean.Message == Messages.Off, "retry finished cleanup");
});

Test("emergency OFF skips unverified adapter cleanup but clears owned filters", (b,c) => {
    Connect(b,c);
    int cleanCalls = b.Calls.Count(x => x == "clean");
    Require(c.EmergencyOff(() => false).Message == Messages.EmergencyFiltersCleared, "unknown ownership");
    Require(b.GuardClear && b.Calls.Count(x => x == "clean") == cleanCalls, "unverified cleanup not attempted");
});

Test("emergency OFF reports failed disarm even when cleanup succeeds", (b,c) => {
    Connect(b,c);
    b.DisarmError = new InvalidOperationException();
    var reply = c.EmergencyOff(() => true);
    Require(!reply.Success && reply.Message.Contains("filter removal unconfirmed"), "unconfirmed removal");
    Require(b.GuardArmed && !b.CleanupPending, "test did not falsely report full clearance");
});

Test("tunnel restart with failing cleanup never calls emergency disarm", (b,c) => {
    Connect(b,c);
    b.CleanupOk = false;
    b.Underlay = null;
    c.Tick(epoch.AddSeconds(11));
    Require(b.Enabled && b.GuardArmed && !b.Calls.Contains("disarm"), "ON remains fail-closed");
});

int routeScenarios = RouteTests.Run();
Require(OpenConnectDiagnostics.Classify("Failed to connect to gateway.example.test:443: timed out") ==
    "OpenConnect TCP: could not reach the gateway.", "transport diagnostic must omit gateway details");
Require(OpenConnectDiagnostics.Classify("Server certificate verify failed: signer not found") ==
    "OpenConnect certificate: issuer is not trusted.", "certificate category");
Require(OpenConnectDiagnostics.Classify("Server certificate verify failed: account@example.test") ==
    "OpenConnect certificate: verification reported an error.", "unrecognized certificate details must be omitted");
Require(OpenConnectDiagnostics.Classify("Unexpected 403 result from server") ==
    "OpenConnect HTTP: gateway returned 403.", "HTTP status category");
Require(OpenConnectDiagnostics.Classify("User input required in non-interactive mode") ==
    "OpenConnect authentication: server requires input the service cannot supply.", "interactive authentication category");
Require(OpenConnectDiagnostics.Classify("fgetws (stdin): Illegal byte sequence") ==
    "OpenConnect authentication: could not read password input.", "stdin decoding failure");
Require(OpenConnectDiagnostics.Classify("Password:***") ==
    "OpenConnect authentication: prompted for a password.", "password prompt category");
Require(OpenConnectDiagnostics.Classify("Passcode: ***") ==
    "OpenConnect authentication: prompted for a passcode.", "passcode prompt category");
Require(OpenConnectDiagnostics.Classify("GROUP: [private-choice|another-choice]:***") ==
    "OpenConnect authentication: prompted to choose an option.", "choice category without raw labels");
Require(OpenConnectDiagnostics.Classify("Could not open Wintun adapter 'private-name': details") ==
    "OpenConnect tunnel: Wintun adapter or session setup failed.", "tunnel category must omit adapter details");
Require(OpenConnectDiagnostics.Classify("Set-Cookie: session=private-value") == null &&
    OpenConnectDiagnostics.Classify("https://gateway.example.test/auth?user=private-value") == null,
    "unrecognized engine output must not enter the journal");
Console.WriteLine("PASS sanitized OpenConnect diagnostics");
Require(OpenConnectPasswordInput.SelectEncoding("Ascii-demo!", 1252)?.CodePage == 1252,
    "ASCII password uses the Windows ANSI code page");
Require(OpenConnectPasswordInput.SelectEncoding("ab\u20ac-demo!", 1251)?.CodePage == 1251,
    "characters supported by the Windows ANSI code page use that page");
Require(OpenConnectPasswordInput.SelectEncoding("\u042e\u043b\u0430-demo!", 1252)?.CodePage == 1251,
    "Cyrillic is sent unchanged on non-Cyrillic Windows");
Require(OpenConnectPasswordInput.SelectEncoding("Caf\u00e9-demo!", 65001)?.CodePage == 1252,
    "UTF-8 system locale uses a compatible legacy-engine code page");
Require(OpenConnectPasswordInput.SelectEncoding("Caf\u00e9-\u042e-\U0001f680!", 1252) == null,
    "unrepresentable input fails without sending replacement characters");
Console.WriteLine("PASS OpenConnect password input code pages");
Console.WriteLine($"{passed} controller scenarios and {routeScenarios} route scenarios passed.");

sealed class Fake : IVpnBackend
{
    public bool Enabled { get; set; }
    public bool Configured { get; set; } = true;
    public bool CanEnable { get; set; } = true;
    public bool GuardArmed { get; set; }
    public bool GuardClear => !GuardArmed && Allowed == null;
    public bool ProcessRunning { get; set; }
    public bool CleanupPending { get; set; }
    public string? CleanupProblem { get; set; }
    public string? Underlay { get; set; } = "wifi";
    public TunnelIdentity? ConnectedTunnel { get; set; }
    public TunnelIdentity? Allowed { get; private set; }
    public bool CleanupOk { get; set; } = true;
    public Exception? CleanupError { get; set; }
    public Exception? DisarmError { get; set; }
    public bool ArmOk { get; set; } = true;
    public bool VerifyPermitOk { get; set; } = true;
    public int Starts { get; private set; }
    public List<string> Calls { get; } = [];
    public void Arm() { Calls.Add("arm"); GuardArmed = ArmOk; }
    public void Seal() { Calls.Add("seal"); Allowed = null; }
    public void Permit(TunnelIdentity tunnel) { Calls.Add("permit"); Allowed = tunnel; }
    public bool PermitVerified(TunnelIdentity tunnel) => VerifyPermitOk && Allowed == tunnel;
    public void Start() { if (!GuardArmed) throw new Exception(); Calls.Add("start"); Starts++; ProcessRunning = true; }
    public bool StopAndClean()
    {
        Calls.Add("clean");
        if (CleanupError is not null) throw CleanupError;
        ProcessRunning = false;
        ConnectedTunnel = null;
        CleanupPending = !CleanupOk;
        return CleanupOk;
    }
    public void Disarm()
    {
        Calls.Add("disarm");
        if (DisarmError is not null) throw DisarmError;
        GuardArmed = false;
    }
}
