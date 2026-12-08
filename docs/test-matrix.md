# Test matrix

The managed test program uses a fake backend and never opens a VPN, changes routes or calls a Windows API. Local managed builds use the .NET 10 SDK.

| Scenario | Managed simulation | Live Windows |
|---|---|---|
| On, off, status; missing profile; duplicate off | Covered | Pending |
| Stable-network delay and no network at boot | Covered | Pending |
| Rejection, process exit and repeated retries | Covered | Pending |
| Hung connection | Covered | Pending |
| Wi-Fi down/up and interface switch | Covered | Pending |
| Resume and shutdown | Covered | Pending |
| Persistent desired mode after restart | Covered | Pending |
| Protection failure and changed tunnel identity | Covered | Pending |
| Cleanup failure, interrupted off and automatic retry | Covered | Pending |
| Concurrent on/off | Covered | Pending |
| Boot-time and persistent WFP policy handoff | Architecture only | Pending |
| Native filter identity and precedence; other VPNs | Architecture only | Pending |
| Packet-level IPv4/IPv6, DNS, UDP and forwarding | Architecture only | Pending |
| DHCP renewal; sleep, hibernate, Fast Startup | Partial lifecycle simulation | Pending |
| Windows Update, repair, upgrade and uninstall | Packaging design | Pending |
| Real OpenConnect 9.21 connection and route cleanup | Backend source | Pending |
| 24-hour stability | — | Pending |

## Work VPN 0.1.8 on Windows 10 Pro 22H2 x64

The UTM guest passed 29 controller checks and 10 route ownership checks. With a synthetic profile, it passed MSI installation, upgrade with profile preservation, repair, uninstall, boot in OFF mode, direct HTTPS blocking by known IP, persistent WFP protection after service stop, local `recover-off`, reactivation and ordinary OFF with the same service PID. The terminal setup installed the same MSI and opened first-time profile entry automatically. A repeated setup preserved the saved profile byte for byte.

Validate Windows 11 and the remaining Windows 10 cases on authorized test machines. Prefer isolation and keep the existing VPN active during builds and simulation. In a VM, record the guest/host topology and observe the guest virtual interface before host forwarding, since a host VPN can mask guest egress at an external IP-check endpoint. Verify boot, login, sleep, hibernate, network switching and other VPN scenarios with that independent capture or an authorized test gateway, a local Packet Monitor capture, WFP policy snapshots and connection logs. Expected external traffic in enabled mode is the configured VPN transport plus the explicitly defined network bootstrap exception. A state log alone cannot prove zero egress.

Complete the remaining live and distribution checks before describing the product as generally supported.

## Work VPN 0.1.9 on Windows 10 Pro 22H2 x64

The managed suite passed 33 controller checks and 10 route ownership checks. A Windows 10 UTM guest reproduced the 0.1.8 cleanup failure with a synthetic version 2 journal and a reassigned interface LUID. The release installer completed the 0.1.8 to 0.1.9 upgrade in one setup run, cleared the journal, preserved the profile and underlay IPv4 routes, and returned `VPN off.`.

Clean setup opened interactive profile entry and returned `VPN off.`. A repeat setup preserved the new synthetic profile byte for byte. With the synthetic gateway, the guest blocked direct IPv4 HTTPS to a known endpoint, retained WFP policy after stopping the service, and recovered ordinary HTTPS with `recover-off`. A second activation followed by ordinary `off` cleared the journal and WFP rules while keeping the service process running.

Windows Installer repair with the verified distribution MSI and `/fav` returned 0 and restarted the service. The profile remained unchanged, WFP readback was clear, and HTTPS returned 200 on retry. Repair needs the source MSI after the initial setup removes its temporary package.

After a Windows reboot in OFF mode, the service started automatically, the original synthetic profile matched its stored hash, WFP readback was clear, and direct HTTPS returned 200.

The original Windows 10 workstation also completed the upgrade with the handoff build. Its saved profile was unchanged, `work-vpn status` returned `VPN off.` with exit code 0, and the temporary VPN stayed connected during installation. A successful connection with the corporate profile remains unverified.
