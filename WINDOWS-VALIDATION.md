# Windows acceptance checklist — pending

Use a spare Windows machine or local console, never a remote-only session. Close Claude and critical work. Keep the binary and unlock script offline. Verify the package checksum. Capture traffic on the physical adapter and the tunnel. Use an independent harmless endpoint under your control, never a live Claude account.

| Test | Expected observation |
|---|---|
| Status before install | 0/3 or account for older rules |
| Install with healthy VPN | 3/3, tunnel remains usable |
| Independent TCP and UDP traffic | No direct test traffic on physical adapter |
| Manual disconnect and silent failure | No non-exempt external IPv4 test traffic or non-loopback IPv6 |
| Unplug Wi-Fi / change interfaces | No test traffic escapes on a new interface |
| Stop guard process | Policy remains present; repeat packet tests |
| Reconnect | Tunnel works with same adapter and endpoint or recover offline |
| DNS and IPv6 | No non-exempt off-tunnel DNS or IPv6 test traffic |
| Disposable process watchdog test | Recognized Claude stops; unrelated Node and Codex remain |
| Offline unlock | 0/3; unrelated policy unchanged |

OpenVPN transport traffic to the configured server and local link-layer traffic are expected. Filter presence and IP echo checks alone are insufficient. Record timestamps, interface identity, packet-capture results and sanitized logs. Test sleep/resume, reboot and BFE lifecycle separately in a disposable environment. This beta does not claim boot-time protection.
