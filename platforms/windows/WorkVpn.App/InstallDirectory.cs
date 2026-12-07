using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace WorkVpn;

[SupportedOSPlatform("windows")]
internal static class InstallDirectory
{
    public static void Prepare()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException();
        if (!Environment.Is64BitOperatingSystem || Environment.OSVersion.Version.Major < 10)
            throw new PlatformNotSupportedException();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var directory = new DirectoryInfo(Settings.Root);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(admins);
        foreach (var sid in new[] { system, admins })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        if (!directory.Exists) directory.Create(security);
        Verify();
    }

    public static void Verify()
    {
        var directory = new DirectoryInfo(Settings.Root);
        if (!directory.Exists || directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new UnauthorizedAccessException();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var actual = directory.GetAccessControl();
        if (actual.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
            (!owner.Equals(system) && !owner.Equals(admins))) throw new UnauthorizedAccessException();
        foreach (FileSystemAccessRule rule in actual.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow &&
                !rule.IdentityReference.Equals(system) && !rule.IdentityReference.Equals(admins))
                throw new UnauthorizedAccessException();
        if (!actual.AreAccessRulesProtected || directory.EnumerateFileSystemInfos().Any(e =>
                e.Attributes.HasFlag(FileAttributes.ReparsePoint)))
            throw new UnauthorizedAccessException();
    }
}
