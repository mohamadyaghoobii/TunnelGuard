package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)
var ansi bool
var statusVisible bool
func initConsole() {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" { return }
	h := syscall.Handle(os.Stdout.Fd())
	var mode uint32
	get := kernel.NewProc("GetConsoleMode")
	set := kernel.NewProc("SetConsoleMode")
	if r, _, _ := get.Call(uintptr(h), uintptr(unsafe.Pointer(&mode))); r != 0 {
		r, _, _ = set.Call(uintptr(h), uintptr(mode|0x0004))
		ansi = r != 0
	}
}
func color(code, s string) string {
	if !ansi { return s }
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func paint(state, s string) string {
	switch state {
	case "UP", "OK", "VPN HEALTHY": return color("1;32", s)
	case "PROBE DEGRADED", "RECOVERY CHECK": return color("1;33", s)
	case "DOWN", "ROUTE DOWN", "PROBE UNHEALTHY", "WFP LOCK LOST": return color("1;31", s)
	default: return color("90", s)
	}
}
func banner() {
	fmt.Println(color("1;36", "\n  ======================================================\n     T U N N E L G U A R D     v2.0.0-beta.1\n  ======================================================"))
	fmt.Print("  CLI + Desktop protection  |  Windows 10/11\n  Full-tunnel IPv4 watchdog | Ctrl+C stops watchdog only\n\n")
}
func clearStatus() {
	if ansi && statusVisible { fmt.Print("\r\x1b[2K"); statusVisible = false }
}
func eventColor(s string) string {
	switch {
	case strings.Contains(s, "STOPPED"), strings.Contains(s, "ROUTE DOWN"), strings.Contains(s, "PROBE UNHEALTHY"): return color("1;31", s)
	case strings.Contains(s, "WARNING"), strings.Contains(s, "DEGRADED"), strings.Contains(s, "RECOVERY"): return color("33", s)
	case strings.Contains(s, "VPN HEALTHY"), strings.Contains(s, "ARMED"): return color("32", s)
	default: return s
	}
}
func statusLine(state string, dry, strict, policyOK bool, running, stopped, inaccessible int, interval time.Duration) {
	if !ansi { return }
	clearStatus()
	mode := "ENFORCE"
	if dry { mode = "DRY RUN" }
	network := "WATCHDOG ONLY"
	if strict {
		if policyOK { network = color("1;36", "WFP 3/3") } else { network = color("1;31", "WFP ERROR") }
	}
	fmt.Print(fmt.Sprintf("  %s | %s | %s | Found %d / Killed %d / Err %d | %v", network, mode, paint(state, state), running, stopped, inaccessible, interval))
	statusVisible = true
}
