# Work VPN

[Релиз для Windows x64](https://github.com/alexandr1369/work-vpn/releases/tag/v0.1.11) · [Установка и команды](docs/install-windows-ru.md)

Automatic OpenConnect connection with a fail-closed kill switch and a minimal command-line interface.

| Platform | Architecture | Status |
|---|---|---|
| macOS | Apple Silicon | Existing implementation; published source checkout still to be linked |
| Windows 10 22H2 (19045) | x64 | Work VPN 0.1.11 Preview, installer and synthetic-profile validation |
| Windows 11 | x64 | Same installer target; validation pending |
| Windows ARM64 / x86 | — | Not yet qualified |

This checkout contains a Windows implementation preview and the locally available macOS CLI reference. It is not a production release. The current Mac installation is independent of this folder.

```text
work-vpn on
work-vpn status
work-vpn off
```

Running `work-vpn` without arguments enables the VPN. The Windows service runs independently of the login session. The VPN's enabled state persists across restarts. An explicit `off` clears the enabled state and removes only Work VPN's protection after network cleanup.

## Install

- **Windows x64** — [one-command setup and first use](docs/install-windows-ru.md).
- **macOS** — [existing command and integration notes](platforms/macos/README.md).

## Project

- [Windows build and setup](docs/windows.md)
- [Lifecycle and security design](docs/architecture.md)
- [Acceptance tests](docs/test-matrix.md)
- [Windows dependency sources and notices](docs/third-party.md)
- [macOS integration](platforms/macos/README.md)

The GitHub workflow builds the managed component and Windows-native guard without activating a VPN. A future stable release can publish macOS and Windows installers under a single version in GitHub Releases. No live server credentials, endpoint addresses, or certificate pins belong in this repository.
