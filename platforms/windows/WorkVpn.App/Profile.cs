using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WorkVpn;

internal record Profile(string Server, string Gateway, string Username, Guid AdapterId,
    string AdapterName, string OperatorSid, string? CertificatePin, string? AuthGroup, bool ManagedAdapter = false)
{
    [JsonIgnore] public Uri Endpoint => new(Server);
    [JsonIgnore] public IPAddress Address => IPAddress.Parse(Gateway);
    internal static string ManagedName(Guid id) => "Work VPN " + id.ToString("N");

    public void Validate()
    {
        if (!Uri.TryCreate(Server, UriKind.Absolute, out var uri) || uri.Scheme != "https" ||
            uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4) ||
            uri.UserInfo.Length != 0 || !ValidServerSelector(uri.Query) || uri.Fragment.Length != 0 ||
            !IPAddress.TryParse(Gateway, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
            IPAddress.IsLoopback(ip) || ip.GetAddressBytes()[0] is 0 or >= 224 || ip.ToString() != Gateway ||
            AdapterId == Guid.Empty || string.IsNullOrWhiteSpace(AdapterName) ||
            (ManagedAdapter && AdapterName != ManagedName(AdapterId)) ||
            string.IsNullOrWhiteSpace(Username) || Username.Any(char.IsControl) ||
            (CertificatePin != null && !CertificatePin.StartsWith("pin-sha256:", StringComparison.Ordinal) &&
             !CertificatePin.StartsWith("sha256:", StringComparison.Ordinal)))
            throw new ArgumentException("Invalid VPN configuration.");
    }

    // Some gateways use a bare query selector for their initial authentication request.
    private static bool ValidServerSelector(string query) =>
        query.Length == 0 || (query.Length is >= 2 and <= 33 &&
            query.AsSpan(1).IndexOfAnyExcept("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") < 0);
}

internal record Request(string Command, Profile? Profile = null, string? Password = null);

[SupportedOSPlatform("windows")]
internal static class ConfigurationPrompt
{
    internal static Request Read()
    {
        var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException();

        static string Ask(string label) { Console.Write(label + ": "); return Console.ReadLine()?.Trim() ?? ""; }
        string server = Ask("HTTPS VPN URL");
        string gateway = Ask("VPN gateway IPv4");
        string username = Ask("VPN username");
        Guid id = Guid.NewGuid();
        string operatorSid = Ask("Operator SID (Enter for current user)");
        if (operatorSid.Length == 0) operatorSid = identity.User!.Value;
        _ = new SecurityIdentifier(operatorSid);
        string pin = Ask("Certificate pin (optional)");
        string group = Ask("Authentication group (optional)");
        var profile = new Profile(server, gateway, username, id, Profile.ManagedName(id), operatorSid,
            pin.Length == 0 ? null : pin, group.Length == 0 ? null : group, true);
        profile.Validate();
        Console.Write("VPN password: ");
        var password = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace && password.Length > 0) password.Length--;
            else if (!char.IsControl(key.KeyChar)) password.Append(key.KeyChar);
        }
        Console.WriteLine();
        if (password.Length == 0) throw new ArgumentException("Password required.");
        return new("setup", profile, password.ToString());
    }
}

[SupportedOSPlatform("windows")]
internal sealed class Settings
{
    internal static readonly string Root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WorkVPN");
    private static string ModePath => Path.Combine(Root, "enabled");
    private static string ProfilePath => Path.Combine(Root, "profile.json");
    private record StoredProfile(Profile Profile, byte[] Password);
    internal static string CleanupPath => Path.Combine(Root, "cleanup.json");

    public bool Enabled
    {
        get => !File.Exists(ModePath) ? false : File.ReadAllText(ModePath).Trim() switch
        {
            "on" => true, "off" => false, _ => throw new InvalidDataException("Invalid VPN mode")
        };
        set => WriteAtomic(ModePath, Encoding.UTF8.GetBytes(value ? "on" : "off"));
    }

    public Profile? ReadProfile()
    {
        if (!File.Exists(ProfilePath)) return null;
        var profile = ReadStored().Profile;
        profile.Validate();
        return profile;
    }

    private static StoredProfile ReadStored() => JsonSerializer.Deserialize<StoredProfile>(File.ReadAllText(ProfilePath))
        ?? throw new InvalidDataException("Invalid profile");

    public string Password()
    {
        byte[] clear = Protect(ReadStored().Password, false);
        try { return Encoding.UTF8.GetString(clear); }
        finally { Array.Clear(clear); }
    }

    public void Save(Profile profile, string password)
    {
        profile.Validate();
        _ = new SecurityIdentifier(profile.OperatorSid);
        // DPAPI runs under the service identity. The installer restricts the data directory.
        WriteAtomic(ProfilePath, JsonSerializer.SerializeToUtf8Bytes(
            new StoredProfile(profile, Protect(Encoding.UTF8.GetBytes(password), true))));
    }

    internal static void WriteAtomic(string path, byte[] bytes)
    {
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes);
                stream.Flush(true);
            }
            if (!MoveFileEx(temporary, path, 0x01 | 0x08))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
        }
        finally { File.Delete(temporary); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public int Length; public IntPtr Data; }
    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref Blob input, string? description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string existing, string destination, uint flags);

    private static byte[] Protect(byte[] bytes, bool encrypt)
    {
        var input = new Blob { Length = bytes.Length, Data = Marshal.AllocHGlobal(bytes.Length) };
        Blob output = default;
        try
        {
            Marshal.Copy(bytes, 0, input.Data, bytes.Length);
            bool success = encrypt
                ? CryptProtectData(ref input, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output)
                : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output);
            if (!success) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            byte[] result = new byte[output.Length];
            Marshal.Copy(output.Data, result, 0, result.Length);
            return result;
        }
        finally
        {
            for (int i = 0; i < input.Length; i++) Marshal.WriteByte(input.Data, i, 0);
            Marshal.FreeHGlobal(input.Data);
            if (output.Data != IntPtr.Zero)
            {
                for (int i = 0; i < output.Length; i++) Marshal.WriteByte(output.Data, i, 0);
                LocalFree(output.Data);
            }
            Array.Clear(bytes);
        }
    }
}
