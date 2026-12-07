using System.ComponentModel;

namespace WorkVpn;

public enum VpnState
{
    Off, Connecting, Waiting, Connected, ProtectionUnknown, CleanupIncomplete
}

public static class Messages
{
    public const string Connected = "Connected. Kill switch on.";
    public const string Waiting = "Waiting for VPN. Direct internet access blocked.";
    public const string Connecting = "Connecting to VPN…";
    public const string Enabled = "VPN already enabled.";
    public const string Off = "VPN off.";
    public const string Shutdown = "VPN and kill switch off.";
    public const string CleanupIncomplete = "VPN shutdown incomplete. Kill switch on.";
    public const string ProtectionUnknown = "Kill switch state unknown.";
    public const string FiltersOffCleanupPending = "Kill switch off. Adapter or route cleanup is pending.";
    public const string NotConfigured = "VPN is not configured.";
    public const string AdapterConflict = "Another VPN adapter prevents safe setup.";
    public const string OperationFailed = "VPN operation failed.";
    public const string EmergencyFiltersCleared = "Emergency OFF: Work VPN filters cleared; adapter or route cleanup is incomplete.";
}

public record Reply(bool Success, string Message);
public record TunnelIdentity(ulong Luid, uint Address);

public interface IVpnBackend
{
    bool Enabled { get; set; }
    bool Configured { get; }
    bool CanEnable => true;
    bool GuardArmed { get; }
    bool GuardClear { get; }
    bool ProcessRunning { get; }
    bool CleanupPending { get; }
    string? CleanupProblem => null;
    string? Underlay { get; }
    TunnelIdentity? ConnectedTunnel { get; }
    void Arm();
    void Seal();
    void Permit(TunnelIdentity tunnel);
    bool PermitVerified(TunnelIdentity tunnel);
    void Start();
    void PrepareTunnel() { }
    bool StopAndClean();
    void Disarm();
}

/// <summary>Serializes all operations; the durable mode distinguishes intentional off from a crash.</summary>
public sealed class Controller(IVpnBackend backend, Action<string> log)
{
    private readonly object gate = new();
    private readonly TimeSpan settle = TimeSpan.FromSeconds(9);
    private readonly TimeSpan retry = TimeSpan.FromSeconds(5);
    private readonly TimeSpan connectTimeout = TimeSpan.FromSeconds(60);
    private VpnState state = VpnState.Off;
    private string? underlay;
    private DateTimeOffset stableSince, nextAttempt, startedAt;
    private TunnelIdentity? allowed;
    private string? offFailure;

    public VpnState State { get { lock (gate) return state; } }

    public Reply On(DateTimeOffset now)
    {
        lock (gate)
        {
            try
            {
                if (!backend.Configured) return new(false, Messages.NotConfigured);
                bool already = backend.Enabled;
                if (!already && !backend.CanEnable) return new(false, Messages.AdapterConflict);
                backend.Enabled = true;
                if (!backend.GuardArmed)
                {
                    backend.Seal();
                    backend.Arm();
                }
                if (!backend.GuardArmed) return Unknown();
                if (!already)
                {
                    underlay = null;
                    nextAttempt = now;
                    SetState(VpnState.Connecting);
                }
                return new(true, already ? Messages.Enabled : Messages.Connecting);
            }
            catch (Exception e)
            {
                log("Enable failed: " + e.GetType().Name);
                return Unknown();
            }
        }
    }

    public Reply Off()
    {
        lock (gate)
        {
            offFailure = null;
            try
            {
                backend.Enabled = false;
                backend.Seal();
                allowed = null;
                if (!backend.StopAndClean())
                {
                    SetState(VpnState.CleanupIncomplete);
                    return backend.GuardArmed
                        ? new(false, Messages.CleanupIncomplete) : Unknown();
                }
                backend.Disarm();
                if (!backend.GuardClear) return Unknown();
                underlay = null;
                SetState(VpnState.Off);
                return new(true, Messages.Shutdown);
            }
            catch (Exception e)
            {
                offFailure = e is Win32Exception native
                    ? $"Shutdown failed: Win32 {native.NativeErrorCode}."
                    : $"Shutdown failed: {e.GetType().Name} (0x{e.HResult:X8}).";
                log(offFailure);
                return Unknown();
            }
        }
    }

    public Reply PrepareSetup()
    {
        lock (gate)
        {
            if (backend.Enabled)
                return new(false, "Work VPN is enabled. Turn Work VPN off before setup.");

            var status = Status();
            if (status.Success) return status;

            var result = Off();
            status = Status();
            if (result.Success) return status;

            var detail = string.Join(" ", new[] { backend.CleanupProblem, offFailure }
                .Where(message => !string.IsNullOrEmpty(message)));
            return new(false, string.IsNullOrEmpty(detail)
                ? (status.Success ? "Work VPN setup could not finish cleanup." : status.Message)
                : status.Message + " " + detail);
        }
    }

    public Reply Status()
    {
        lock (gate)
        {
            try
            {
                if (!backend.Enabled)
                {
                    if (backend.GuardClear && !backend.ProcessRunning)
                        return backend.CleanupPending || state == VpnState.CleanupIncomplete
                            ? new(false, Messages.FiltersOffCleanupPending)
                            : new(true, Messages.Off);
                    return backend.GuardArmed
                        ? new(false, Messages.CleanupIncomplete)
                        : new(false, Messages.ProtectionUnknown);
                }
                if (!backend.GuardArmed) return new(false, Messages.ProtectionUnknown);
                if (state == VpnState.Connected && backend.ProcessRunning &&
                    backend.ConnectedTunnel is { } tunnel && backend.PermitVerified(tunnel))
                    return new(true, Messages.Connected);
                return new(true, Messages.Waiting);
            }
            catch { return new(false, Messages.ProtectionUnknown); }
        }
    }

    // This entry point is only used by the explicit, local, stopped-service recovery command.
    public Reply EmergencyOff(Func<bool> canVerifyCleanup)
    {
        lock (gate)
        {
            try { backend.Enabled = false; }
            catch (Exception error)
            {
                LogEmergencyFailure("persist OFF", error);
                return new(false, "Emergency OFF: OFF mode could not be persisted; no filter removal attempted.");
            }

            allowed = null;
            try { backend.Seal(); }
            catch (Exception error) { LogEmergencyFailure("seal tunnel permit", error); }

            bool cleaned = false;
            try { cleaned = canVerifyCleanup() && backend.StopAndClean(); }
            catch (Exception error) { LogEmergencyFailure("verify or clean adapter/routes", error); }

            bool filtersCleared = false;
            try
            {
                backend.Disarm();
                filtersCleared = backend.GuardClear;
            }
            catch (Exception error) { LogEmergencyFailure("remove or verify Work VPN filters", error); }

            if (!filtersCleared)
            {
                SetState(VpnState.ProtectionUnknown);
                return new(false, cleaned
                    ? "Emergency OFF: adapter/routes cleared; Work VPN filter removal unconfirmed."
                    : "Emergency OFF: Work VPN filter removal unconfirmed; adapter or route cleanup is incomplete.");
            }
            underlay = null;
            if (!cleaned)
            {
                SetState(VpnState.CleanupIncomplete);
                return new(false, Messages.EmergencyFiltersCleared);
            }
            SetState(VpnState.Off);
            return new(true, Messages.Shutdown);
        }
    }

    private void LogEmergencyFailure(string stage, Exception error)
    {
        string native = error is Win32Exception win32 ? $", Win32=0x{win32.NativeErrorCode:X8}" : "";
        log($"Emergency OFF failed [{stage}]: {error.GetType().Name}, HRESULT=0x{error.HResult:X8}{native}");
    }

    public void Tick(DateTimeOffset now)
    {
        lock (gate)
        {
            try
            {
                if (!backend.Enabled)
                {
                    if (!backend.GuardClear || backend.ProcessRunning || backend.CleanupPending || state == VpnState.CleanupIncomplete)
                        Off();
                    return;
                }
                if (!backend.GuardArmed)
                {
                    backend.Seal();
                    allowed = null;
                    backend.Arm();
                    if (!backend.GuardArmed) { Unknown(); return; }
                }

                var current = backend.Underlay;
                if (current != underlay)
                {
                    underlay = current;
                    stableSince = now;
                    if (backend.ProcessRunning || allowed != null)
                        Restart(now);
                }
                if (underlay == null || now - stableSince < settle)
                {
                    SetState(VpnState.Waiting);
                    return;
                }
                if (backend.ProcessRunning)
                {
                    backend.PrepareTunnel();
                    var tunnel = backend.ConnectedTunnel;
                    if (tunnel != null)
                    {
                        if (tunnel != allowed || !backend.PermitVerified(tunnel))
                        {
                            backend.Seal();
                            allowed = null;
                            backend.Permit(tunnel);
                            if (!backend.PermitVerified(tunnel))
                            {
                                Restart(now);
                                Unknown();
                                return;
                            }
                            allowed = tunnel;
                        }
                        SetState(VpnState.Connected);
                        return;
                    }
                    if (allowed != null || now - startedAt >= connectTimeout)
                        Restart(now);
                    else
                        SetState(VpnState.Connecting);
                    return;
                }

                if (allowed != null || state is VpnState.Connected or VpnState.Connecting && startedAt != default)
                {
                    Restart(now);
                    startedAt = default;
                    return;
                }
                if (now < nextAttempt) { SetState(VpnState.Waiting); return; }
                if (!backend.StopAndClean())
                {
                    nextAttempt = now + retry;
                    SetState(VpnState.Waiting);
                    return;
                }
                backend.Start();
                startedAt = now;
                SetState(VpnState.Connecting);
            }
            catch (Exception e)
            {
                log("Connection attempt failed: " + e.GetType().Name);
                nextAttempt = now + retry;
                startedAt = default;
                try
                {
                    backend.Seal();
                    allowed = null;
                    backend.StopAndClean();
                    SetState(backend.GuardArmed ? VpnState.Waiting : VpnState.ProtectionUnknown);
                }
                catch { Unknown(); }
            }
        }
    }

    public void NetworkResumed(DateTimeOffset now)
    {
        lock (gate)
        {
            if (!backend.Enabled) return;
            try
            {
                Restart(now);
                underlay = null;
            }
            catch { Unknown(); }
        }
    }

    public void StopService()
    {
        lock (gate)
        {
            // A shutdown is deliberately different from an explicit off.
            // Leave persistent and boot-time protection in place.
            try { backend.Seal(); backend.StopAndClean(); }
            catch (Exception e) { log("Service shutdown failed: " + e.GetType().Name); }
        }
    }

    private void Restart(DateTimeOffset now)
    {
        backend.Seal();
        allowed = null;
        backend.StopAndClean();
        startedAt = default;
        nextAttempt = now + retry;
        SetState(VpnState.Waiting);
    }

    private Reply Unknown()
    {
        SetState(VpnState.ProtectionUnknown);
        return new(false, Messages.ProtectionUnknown);
    }

    private void SetState(VpnState value)
    {
        if (state == value) return;
        state = value;
        log(value switch
        {
            VpnState.Connected => Messages.Connected,
            VpnState.Waiting => Messages.Waiting,
            VpnState.Connecting => Messages.Connecting,
            VpnState.Off => Messages.Off,
            VpnState.CleanupIncomplete => Messages.CleanupIncomplete,
            _ => Messages.ProtectionUnknown
        });
    }
}
