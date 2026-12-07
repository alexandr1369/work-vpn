# Windows

## Compatibility targets

- Windows 10 Pro 22H2, build 19045, x64 (the first real test machine).
- Windows 11 x64, including 25H2 and 26H2, plus earlier releases as qualified.
- One x64 package for both OS families. ARM64 and 32-bit Windows require independently built dependencies and testing.

Windows 10 22H2 Pro reached Microsoft's ordinary end of support in October 2025. Running the application there is a compatibility goal and is distinct from Microsoft's OS and .NET support commitments. The customer should use the relevant available security updates.

## Build on Windows (does not start any VPN)

Prerequisites: .NET 10 SDK, Visual Studio 2022 Build Tools with x64 C++ and Windows SDK, WiX CLI 6 with the matching Util extension for the installer, and an approved OpenConnect 9.21 Windows bundle. Register the matching extension with `wix extension add -g WixToolset.Util.wixext/6.0.2` when using WiX 6.0.2, or pass the extension DLL to `-WixUtilExtension` for an offline build.

From an x64 Visual Studio Developer PowerShell in the repository:

```powershell
dotnet run --project platforms/windows/WorkVpn.Tests/WorkVpn.Tests.csproj -c Release
dotnet build platforms/windows/WorkVpn.App/WorkVpn.App.csproj -c Release
.\platforms\windows\build.ps1 -ManagerOnly
```

For packaging, use a fresh output directory and a vetted dependency folder containing `openconnect.exe`, `wintun.dll`, the necessary runtime libraries and license notices in `LICENSES`. The build copies the repository's `routing/work-vpn-tunnel.js` into the MSI and verifies its hash. An upstream Windows routing script in the dependency folder is excluded. The build checks the OpenConnect version and produces the MSI and SHA-256 checksum.
The build checks the AMD64 PE headers of the manager, guard, and bundled executables, libraries, and drivers before packaging.

```powershell
.\platforms\windows\build.ps1 -EngineDirectory C:\Approved\OpenConnect-9.21 -Output C:\Builds\WorkVPN-Preview
```

From Windows build 19041 onward, the service provisions a private Wintun adapter on the first connection attempt. Setup generates a profile-specific software-device GUID and name. The service verifies the resulting interface GUID, LUID and index before configuring it. The Wintun installer may touch existing Wintun devices during its driver maintenance, so the service declines activation when it detects another Wintun software device. A regular Windows VPN using a different driver still requires coexistence tests.

## Future integration test

Prefer an authorized isolated Windows VM or separate test machine with a recovery console. Keep the designer's existing VPN active during builds and non-invasive simulations; WFP enforcement is system-wide and may interrupt it. If live testing on the main Windows system is necessary, arrange it with the designer first and prepare offline recovery instructions. Explain each necessary temporary VPN switch and wait for the designer to perform it manually and confirm. Never manipulate the existing VPN or bypass mandatory network policy. At completion ask the designer to restore the prior VPN connection if it was temporarily disconnected. If neither authorized isolation nor a safe approved live test is available, record the blocker. Confirm the full matrix before a general release. Install using the locally built MSI and make sure the product's ACLs, service recovery settings and boot filters are correct. All Work VPN off and uninstall operations refer solely to its test instance.

Save the [Russian offline recovery instructions](recovery-ru.md) before the first live test.

Run `work-vpn setup` from an elevated PowerShell. Enter the authorized VPN endpoint URL, its IPv4 address, username, operator SID, optional verified certificate pin, optional authentication group and password. The adapter name is allocated automatically. The Windows service protects the credentials with DPAPI under its service identity. A pre-0.1.1 profile must be reconfigured while OFF. If an older version still has an unfinished cleanup record, finish that cleanup with its operating procedure before upgrading.

Once setup and guard tests are approved in the VM, use the normal `on`, `status`, and `off` commands. Installing by itself leaves the desired VPN mode off. The background service remains available to accept commands even in off mode; the VPN autoconnection and product filters are disabled when off completes.

Logs are in `%ProgramData%\WorkVPN\events.log`; access is limited to SYSTEM and Administrators. They contain state transitions and sanitized failure categories, not packets or secrets.

## Current limitations

- Service installation and removal, WFP enforcement, and packet capture require live Windows qualification. Compilation and simulated tests cover separate behavior.
- The private adapter lifecycle, graceful OpenConnect termination, and DHCP renewal behavior require live qualification. The routing callback writes a bounded parameter file and signals a reconnect. Routing writes belong to the service and target the validated adapter only.
- The route set excludes the gateway's exact IPv4 address, leaving its existing underlay route untouched. More-specific routes on other adapters can make a destination unreachable while the guard is active. Split excludes, WINS and global DNS/domain changes are outside the Windows full-tunnel policy.
- The service journals committed routes and reports incomplete cleanup if a record changes or ownership is ambiguous. Windows does not expose an atomic conditional route deletion with a compare of mutable fields. The check and removal use an exact key on the dedicated adapter, and an administrator should avoid editing this private adapter during operation.
- Direct IPv6 is intentionally blocked in enabled mode pending a tested IPv6 tunnel policy. IP forwarding is blocked. DHCP broadcast is allowed for IPv4 acquisition; unicast renewal needs qualification on the actual network.
- A provider that mandates interactive MFA/SSO may require legitimate user interaction. This preview implements the username/password non-interactive method only.

Microsoft references: [WFP operation](https://learn.microsoft.com/windows/win32/fwp/basic-operation), [.NET Windows support](https://learn.microsoft.com/dotnet/core/install/windows), [Windows 10 lifecycle](https://learn.microsoft.com/windows/release-health/release-information).
