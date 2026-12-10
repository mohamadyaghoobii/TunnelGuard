# Changelog

## 2.0.0-beta.1

- Rename the project to TunnelGuard while retaining WFP filter identifiers.
- Add opt-in experimental persistent WFP packet lock, IPv6 blocking, and network status and recovery commands.
- Preserve CLI and Desktop watchdog, bound TCP probes, colored status and dry run.
- Add Windows build automation and explicit live-network validation requirements.

Native Windows network acceptance is pending.

## 1.2.0

- Extend detection to Claude Desktop and recognized helpers.
- Reduce default route polling to 100 ms, configurable to 50 ms.
- Add recovery gating, dry run, terminal counters and unit tests.
