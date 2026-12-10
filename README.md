# TunnelGuard

**Windows VPN network lock and real-time Claude CLI & Desktop watchdog.**

![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-blue)
![Language](https://img.shields.io/badge/Go-1.23%2B-00ADD8)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-experimental%20beta-orange)

> **Experimental beta, not certified leak-proof.** The network lock has not been validated on a live Windows/OpenVPN connection. Do not use a live Claude session as your first test. Strict mode affects the entire host network.

TunnelGuard provides an independent layer alongside OpenVPN Connect's Seamless Tunnel and Block IPv6 settings. It uses native Windows Filtering Platform (WFP) for an opt-in persistent packet policy and a process watchdog for recognized Claude executables and npm CLI entry points. No external Go modules or custom driver installation.

## Architecture

| Layer | Function |
|---|---|
| OpenVPN Connect | VPN transport and native seamless tunnel protection |
| WFP packet lock | Pre-installed outbound IPv4 restrictions and IPv6 blocking |
| Watchdog | Route/probe checks, forced termination of recognized Claude processes |
| Recovery | Local, elevated removal of only the project's own filters |

The 100 ms default route polling interval is not an IP-leak guarantee. Network restrictions are intended to be applied before a failure rather than in reaction to it.

## Download and run

Download the Windows x64 ZIP from [Releases](https://github.com/mohamadyaghoobii/TunnelGuard/releases) when a build is available, or build from source. The executable is unsigned.

1. Save your work and close Claude CLI and Desktop. Connect OpenVPN in full-tunnel IPv4 mode. Keep the entire extracted folder and the offline unlock command locally.
2. Enable Seamless Tunnel and Block IPv6 in OpenVPN. Identify the **actual remote VPN server IPv4** in the connection log, not the VPN exit IP from an IP-check website.
3. For strict mode, run START-STRICT.cmd as administrator. Select the OpenVPN adapter with ROUTE OK, enter the actual server address, read the system-wide warning, and type LOCK.
4. Confirm WFP LOCK INSTALLED 3/3, choose the optional bound TCP probes, then type START. Keep the terminal open for process enforcement.
5. With Claude closed, perform the independent packet tests in [WINDOWS-VALIDATION.md](WINDOWS-VALIDATION.md). Filter presence is not proof of packet enforcement.

Without strict mode, run TunnelGuard.exe normally to use the reactive watchdog only.

## CLI

```powershell
.\TunnelGuard.exe --check
.\TunnelGuard.exe --dry-run
.\TunnelGuard.exe --interval 50ms
.\TunnelGuard.exe --network-lock
.\TunnelGuard.exe --network-status
.\TunnelGuard.exe --network-unlock
```

The default interval is 100 ms (50 ms to 1 s configurable). Use --adapter for the exact adapter alias or GUID, --probe off to disable TCP health checks, and --version to display the version. Strict mode requires interactive confirmation and elevation. The watchdog never restarts Claude.

## Network design and limitations

- Two persistent IPv4 outbound packet block filters use the selected adapter index and LUID. Each excludes loopback and the literal remote VPN server address. A third filter blocks non-loopback IPv6. Policy is installed transactionally before watchdog operation.
- The VPN endpoint exception applies to any application reaching that IPv4, not just the VPN transport or a particular port. No general DNS, LAN or DHCP exception is made. Reconnect with rotating endpoints, DHCP renewal and other networking may fail.
- Filter status checks presence and selected metadata, not actual packet delivery or every condition. Policy persistence is not boot-time enforcement. BFE failure, other drivers, forwarding, WSL, virtual machines and alternate compartments are not certified covered.
- Recognized Claude processes in the current Windows session are stopped on unsafe state. Unknown helpers, inaccessible processes and other sessions may remain. Codex and unrelated Node processes are not intentionally terminated. Forced termination can interrupt file writes.
- TCP probes connect to independent public endpoints through the selected interface, with no application payload. Probe failures can cause false positives and silent failures take longer than a polling tick.
- Logs are local under %APPDATA%\TunnelGuard\guard.log. NO_COLOR=1 disables ANSI terminal colors.

## Offline recovery

Close Claude. Run UNLOCK-NETWORK.cmd as administrator, or use --network-unlock from an elevated local terminal. Then run NETWORK-STATUS.cmd and expect 0/3. This removes only TunnelGuard's filter keys and dedicated sublayer. It does not disable OpenVPN or reset Windows Firewall. **Closing the watchdog or rebooting is not an unlock procedure.** Keep the local executable and recovery script accessible without internet.

## Build and tests

```powershell
go test -v ./...
go build -trimpath -ldflags '-s -w' -o TunnelGuard.exe .
```

Go 1.23+, Windows amd64. CI builds the executable and packages it with scripts and documentation. Portable unit tests cover process matching, route/probe state transitions and endpoint validation. Windows ABI tests do not replace live network tests.

## Validation status

The earlier watchdog was observed by the project owner stopping seven Claude processes with zero reported termination errors. Native WFP installation, reconnect, packet-level behavior and offline recovery still require live Windows validation. No zero-leak or zero-latency guarantee is made.

See [security policy](SECURITY.md), [changelog](CHANGELOG.md) and [validation checklist](WINDOWS-VALIDATION.md).

Technical reference: [WFP filtering conditions](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer), [WFP object management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management).

MIT licensed. Independent project; not affiliated with Anthropic, OpenVPN or Microsoft.
