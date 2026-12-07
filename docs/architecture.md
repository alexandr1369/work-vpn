# Architecture

The CLI communicates with a Windows service over a local ACL-restricted named pipe. It verifies the pipe's server PID against the SCM before sending a request. Setup is administrator-only. Normal control is limited to the configured operator and administrators.

The controller serializes state changes. It saves the desired mode, confirms the guard before starting OpenConnect and waits for a stable route for nine seconds. Failed attempts retry indefinitely, normally with a five-second interval. A sixty-second connection timeout covers stalled attempts. Restart, network change and resume return to the blocked waiting state.

The native Windows component installs separately identified boot-time and persistent WFP rules in one transaction. Outbound IPv4 and IPv6 transport and IP forwarding are blocked by default. The baseline exceptions are loopback, the configured IPv4 VPN gateway over TCP and DHCP broadcast. A temporary allow filter is scoped to the validated dedicated adapter LUID and assigned IPv4 address. Its dynamic WFP session is closed when the guard is sealed and when the service process exits. No other adapter is broadly permitted. Windows policy arbitration and the actual packet path must be tested before making leak-protection claims.

The guard verifies policy against the filter properties returned by BFE. BFE may set the indexing flag when storing IPv4 address filters. Indexing does not change the rule conditions or its action. Verification still requires the expected lifetime, provider, sublayer, layer, action, weight, and conditions, and rejects disabled persistent rules.

OpenConnect runs with the selected dedicated adapter, trusted upstream routing script, TLS certificate validation, TCP tunnel, and credentials on stdin. The service uses a job object for process ownership. The controller will report connected only after a connection indication, route checks and verification of the guarded tunnel permit. It will report an unknown protection state if verification fails.

On explicit off, the mode is persisted as disabled, the temporary tunnel permit is removed, and the engine is stopped. A saved network snapshot supports conservative cleanup of the dedicated adapter. Only once cleanup is confirmed are product-owned filters removed. A failed cleanup stays blocked and is retried by the supervisor. System shutdown stops the child while retaining the persistent policy and desired mode.

The macOS and Windows implementations share the command/status contract, not platform internals. No installed macOS service paths are moved by this project.
