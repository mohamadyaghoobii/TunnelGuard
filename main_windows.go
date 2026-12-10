package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"math/bits"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlp            = syscall.NewLazyDLL("iphlpapi.dll")
	getAdapters      = iphlp.NewProc("GetAdaptersAddresses")
	getBestInterface = iphlp.NewProc("GetBestInterface")
	kernel           = syscall.NewLazyDLL("kernel32.dll")
	queryImage       = kernel.NewProc("QueryFullProcessImageNameW")
	sessionOf        = kernel.NewProc("ProcessIdToSessionId")
	ntQuery          = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryInformationProcess")
)

// Initial portion of the Windows IP_ADAPTER_ADDRESSES structure.
type adapterRaw struct {
	Length, Index                                uint32
	Next                                         *adapterRaw
	Name                                         *byte
	Unicast, Anycast, Multicast, DNS             unsafe.Pointer
	DNSSuffix, Description, Friendly             *uint16
	Physical                                     [8]byte
	PhysicalLength, Flags, MTU, Type, OperStatus uint32
}
type adapter struct {
	id, name, desc string
	index          uint32
	up             bool
}

func utf16z(p *uint16) string {
	if p == nil {
		return ""
	}
	a := make([]uint16, 0, 64)
	for i := 0; i < 32768; i++ {
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(p), i*2))
		if c == 0 {
			break
		}
		a = append(a, c)
	}
	return syscall.UTF16ToString(a)
}
func bytez(p *byte) string {
	if p == nil {
		return ""
	}
	a := make([]byte, 0, 64)
	for i := 0; i < 1024; i++ {
		c := *(*byte)(unsafe.Add(unsafe.Pointer(p), i))
		if c == 0 {
			break
		}
		a = append(a, c)
	}
	return string(a)
}
func adapters() ([]adapter, error) {
	size := uint32(15000)
	for i := 0; i < 3; i++ {
		if size < 1 || size > 4*1024*1024 {
			return nil, fmt.Errorf("invalid adapter buffer size")
		}
		b := make([]byte, size)
		// AF_INET, skip anycast/multicast/DNS server data.
		r, _, _ := getAdapters.Call(2, 2|4|8, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)))
		if r == 111 {
			continue
		}
		if r != 0 {
			return nil, syscall.Errno(r)
		}
		var out []adapter
		for p := (*adapterRaw)(unsafe.Pointer(&b[0])); p != nil; p = p.Next {
			if p.Index == 0 || p.Type == 24 {
				continue
			}
			out = append(out, adapter{bytez(p.Name), utf16z(p.Friendly), utf16z(p.Description), p.Index, p.OperStatus == 1})
		}
		runtime.KeepAlive(b)
		return out, nil
	}
	return nil, fmt.Errorf("adapter enumeration failed")
}
func best(ip string) (uint32, error) {
	a := net.ParseIP(ip).To4()
	if a == nil {
		return 0, fmt.Errorf("invalid IPv4")
	}
	var idx uint32
	r, _, _ := getBestInterface.Call(uintptr(binary.LittleEndian.Uint32(a)), uintptr(unsafe.Pointer(&idx)))
	if r != 0 {
		return 0, syscall.Errno(r)
	}
	return idx, nil
}

var destinations = []string{"1.1.1.1", "8.8.8.8", "129.6.15.28", "208.67.222.222"}

func routeOK(a adapter) bool {
	if !a.up || a.index == 0 {
		return false
	}
	for _, ip := range destinations {
		idx, e := best(ip)
		if e != nil || idx != a.index {
			return false
		}
	}
	return true
}
func findAdapter(id string) (adapter, error) {
	aa, e := adapters()
	if e != nil {
		return adapter{}, e
	}
	for _, a := range aa {
		if a.id == id {
			return a, nil
		}
	}
	return adapter{}, fmt.Errorf("selected adapter not found")
}
func vpnNamed(a adapter) bool {
	s := strings.ToLower(a.name + " " + a.desc)
	return strings.Contains(s, "openvpn") || strings.Contains(s, "tap-windows") || strings.Contains(s, "wintun") || strings.Contains(s, "ovpn-dco")
}

// Optional active probe: bind outgoing TCP to the selected IPv4 interface.
// No application data is sent. A failure to bind is a failed probe, never a fallback.
func probe(idx uint32) bool {
	targets := []string{"1.1.1.1", "8.8.8.8"}
	ch := make(chan bool, len(targets))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, ip := range targets {
		go func(ip string) {
			d := net.Dialer{Timeout: 900 * time.Millisecond, Control: func(_, _ string, c syscall.RawConn) error {
				var e error
				ce := c.Control(func(fd uintptr) { e = syscall.SetsockoptInt(syscall.Handle(fd), 0, 31, int(bits.ReverseBytes32(idx))) })
				if ce != nil {
					return ce
				}
				return e
			}}
			conn, e := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip, "443"))
			if e == nil {
				conn.Close()
			}
			ch <- e == nil
		}(ip)
	}
	for range targets {
		if <-ch {
			return true
		}
	}
	return false
}

type unicodeString struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

func commandArgs(h syscall.Handle) ([]string, error) {
	var need uint32
	ntQuery.Call(uintptr(h), 60, 0, 0, uintptr(unsafe.Pointer(&need)))
	if need < 16 || need > 1024*1024 {
		return nil, fmt.Errorf("command line unavailable")
	}
	b := make([]byte, need)
	r, _, _ := ntQuery.Call(uintptr(h), 60, uintptr(unsafe.Pointer(&b[0])), uintptr(need), uintptr(unsafe.Pointer(&need)))
	if uint32(r) != 0 {
		return nil, fmt.Errorf("command line query: 0x%x", uint32(r))
	}
	u := (*unicodeString)(unsafe.Pointer(&b[0]))
	start := uintptr(unsafe.Pointer(u.Buffer))
	base := uintptr(unsafe.Pointer(&b[0]))
	n := uintptr(u.Length)
	if n == 0 || n%2 != 0 || start < base || start-base > uintptr(len(b)) || n > uintptr(len(b))-(start-base) {
		return nil, fmt.Errorf("invalid command line")
	}
	s := syscall.UTF16ToString(unsafe.Slice(u.Buffer, int(n/2)))
	runtime.KeepAlive(b)
	p, e := syscall.UTF16PtrFromString(s)
	if e != nil {
		return nil, e
	}
	var argc int32
	argv, e := syscall.CommandLineToArgv(p, &argc)
	if e != nil {
		return nil, e
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(argv))))
	if argc < 1 || argc > 8192 {
		return nil, fmt.Errorf("invalid argument count")
	}
	out := make([]string, 0, argc)
	for i := 0; i < int(argc); i++ {
		out = append(out, utf16z(&argv[i][0]))
	}
	return out, nil
}
func imageName(h syscall.Handle) (string, error) {
	b := make([]uint16, 32768)
	n := uint32(len(b))
	r, _, e := queryImage.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return "", e
	}
	return syscall.UTF16ToString(b[:n]), nil
}
func session(pid uint32) (uint32, bool) {
	var s uint32
	r, _, _ := sessionOf.Call(uintptr(pid), uintptr(unsafe.Pointer(&s)))
	return s, r != 0
}

var lastErrors = map[uint32]time.Time{}

func warnPID(pid uint32, msg string) {
	if len(lastErrors) > 4096 {
		clear(lastErrors)
	}
	if time.Since(lastErrors[pid]) > 30*time.Second {
		logf("WARNING PID %d: %s", pid, msg)
		lastErrors[pid] = time.Now()
	}
}
func scanClaude(ownSession uint32, terminate bool, dry bool) (matched, stopped, inaccessible int) {
	snap, e := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if e != nil {
		warnPID(0, "Cannot enumerate processes: "+e.Error())
		return 0, 0, 1
	}
	defer syscall.CloseHandle(snap)
	p := syscall.ProcessEntry32{Size: uint32(unsafe.Sizeof(syscall.ProcessEntry32{}))}
	for e = syscall.Process32First(snap, &p); e == nil; e = syscall.Process32Next(snap, &p) {
		name := strings.ToLower(syscall.UTF16ToString(p.ExeFile[:]))
		if !claudeExecutable(name) && name != "node.exe" && name != "chrome_crashpad_handler.exe" && name != "crashpad_handler.exe" && name != "claude-helper.exe" {
			continue
		}
		pid := p.ProcessID
		s, ok := session(pid)
		if !ok || s != ownSession {
			continue
		}
		rights := uint32(0x1000)
		if terminate && !dry {
			rights |= 0x0001
		}
		h, e := syscall.OpenProcess(rights, false, pid)
		if e != nil {
			inaccessible++
			if claudeExecutable(name) {
				warnPID(pid, "Cannot inspect candidate (check privilege): "+e.Error())
			}
			continue
		}
		actual, e := imageName(h)
		if e != nil || !strings.EqualFold(filepath.Base(actual), name) {
			syscall.CloseHandle(h)
			continue
		}
		match := claudeExecutable(name) || claudeDesktopHelper(actual)
		if name == "node.exe" {
			args, err := commandArgs(h)
			if err == nil {
				match = claudeNodeArgs(args)
			} else {
				inaccessible++
				warnPID(pid, "Node command line unavailable; left untouched")
			}
		}
		if match {
			matched++
			if dry && terminate {
				warnPID(pid, "DRY RUN: would stop "+name)
			}
			if terminate && !dry {
				if e := syscall.TerminateProcess(h, 1); e != nil {
					inaccessible++
					warnPID(pid, "Cannot terminate Claude: "+e.Error())
				} else {
					stopped++
					logf("STOPPED %s (PID %d)", name, pid)
				}
			}
		}
		syscall.CloseHandle(h)
	}
	return
}

var logfile *os.File

func logf(f string, v ...any) {
	line := time.Now().Format("15:04:05") + "  " + fmt.Sprintf(f, v...)
	clearStatus()
	fmt.Println(eventColor(line))
	if logfile != nil {
		fmt.Fprintln(logfile, time.Now().Format("2006-01-02"), line)
	}
}
func readLine(r *bufio.Reader) string {
	s, e := r.ReadString('\n')
	if e != nil && len(s) == 0 {
		return ""
	}
	return strings.TrimSpace(s)
}

func main() {

	selected := flag.String("adapter", "", "OpenVPN adapter GUID or exact display name")
	interval := flag.Duration("interval", 100*time.Millisecond, "route polling interval (50ms-1s)")
	mode := flag.String("probe", "ask", "active TCP probe: ask, on, off")
	dry := flag.Bool("dry-run", false, "monitor and report without terminating processes")
	check := flag.Bool("check", false, "print adapter and Claude process diagnostics, then exit")
	yes := flag.Bool("yes", false, "skip interactive arming confirmation")
	strict := flag.Bool("network-lock", false, "install experimental SYSTEM-WIDE persistent WFP packet lock and run watchdog")
	serverIP := flag.String("vpn-server", "", "literal IPv4 of actual OpenVPN remote server (not exit IP)")
	unlock := flag.Bool("network-unlock", false, "remove only TunnelGuard persistent WFP filters; requires elevation")
	netStatus := flag.Bool("network-status", false, "inspect installed packet lock filters; requires elevation")
	version := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	initConsole()
	defer clearStatus()
	if *version {
		fmt.Println("TunnelGuard v2.0.0-beta.1")
		return
	}
	if *unlock || *netStatus {
		if *strict || *dry || *check || (*unlock && *netStatus) {
			fmt.Println("Conflicting modes")
			os.Exit(2)
		}
		if *unlock {
			if e := unlockNetwork(); e != nil {
				fmt.Println("UNLOCK FAILED:", e)
				os.Exit(1)
			}
			fmt.Println("Own network filters removed. Existing OpenVPN protection is unchanged.")
			return
		}
		n, e := networkCount()
		if e != nil {
			fmt.Println("NETWORK STATUS UNKNOWN:", e)
			os.Exit(1)
		}
		fmt.Printf("WFP packet lock: %d/3 filters installed (not a traffic test)\n", n)
		return
	}
	if *strict && (*dry || *check || *yes) {
		fmt.Println("Strict mode requires interactive confirmation and cannot use --dry-run, --check or --yes")
		os.Exit(2)
	}
	if *interval < 50*time.Millisecond || *interval > time.Second || (*mode != "ask" && *mode != "on" && *mode != "off") {
		fmt.Fprintln(os.Stderr, "Invalid --interval or --probe")
		os.Exit(2)
	}
	r := bufio.NewReader(os.Stdin)
	banner()
	aa, e := adapters()
	if e != nil || len(aa) == 0 {
		fmt.Println("Adapter enumeration failed:", e)
		return
	}
	own, ok := session(uint32(os.Getpid()))
	if !ok {
		fmt.Println("Cannot identify session; not armed")
		return
	}

	def := 0
	matches := 0
	fmt.Println("  #   LINK   ROUTE  ADAPTER")
	for i, a := range aa {
		link, route := "DOWN", "-"
		if a.up {
			link = "UP"
		}
		if routeOK(a) {
			route = "OK"
			if vpnNamed(a) {
				def = i + 1
				matches++
			}
		}
		fmt.Printf(" %2d   %s   %s  %s | %s\n", i+1, paint(link, fmt.Sprintf("%-4s", link)), paint(route, fmt.Sprintf("%-5s", route)), a.name, a.desc)
		if *check {
			fmt.Printf("      ID: %s\n", a.id)
		}
	}
	if matches != 1 {
		def = 0
	}
	if *check {
		m, _, u := scanClaude(own, false, true)
		fmt.Printf("\n  Claude processes: %d | Uninspectable candidates: %d\n  Diagnostic only: no processes stopped.\n", m, u)
		return
	}
	var a adapter
	if *selected != "" {
		found := 0
		for _, x := range aa {
			if strings.EqualFold(x.id, *selected) || strings.EqualFold(x.name, *selected) {
				a = x
				found++
			}
		}
		if found != 1 {
			fmt.Println("Adapter not uniquely found; not armed")
			return
		}
	} else {
		fmt.Print("\n  Select OpenVPN adapter")
		if def != 0 {
			fmt.Printf(" [%d]", def)
		}
		fmt.Print(": ")
		s := readLine(r)
		n, err := strconv.Atoi(s)
		if s == "" && def != 0 {
			n = def
			err = nil
		}
		if err != nil || n < 1 || n > len(aa) {
			fmt.Println("No valid selection; not armed")
			return
		}
		a = aa[n-1]
	}
	if !vpnNamed(a) {
		fmt.Println("Unrecognized VPN adapter; not armed. Select OpenVPN/TAP/DCO/Wintun.")
		return
	}
	if *strict {
		fmt.Println("\n  STRICT NETWORK LOCK (BETA) | SYSTEM-WIDE | Administrator required")
		fmt.Println("  Blocks non-tunnel outbound IPv4 except the VPN server IP; blocks non-loopback IPv6.")
		fmt.Println("  Other apps, LAN, DNS and DHCP may be affected. Keep UNLOCK-NETWORK.cmd locally.")
		fmt.Println("  Close Claude and other important work before enabling. Filters persist after exit.")
		if *serverIP == "" {
			fmt.Print("  Actual OpenVPN remote server IPv4 (from OpenVPN log): ")
			*serverIP = readLine(r)
		}
		server, e := parseServer(*serverIP)
		if e != nil {
			fmt.Println(e)
			return
		}
		fmt.Printf("  VPN adapter: %s | outer server exception: %s\n", a.name, server)
		fmt.Print("  Type LOCK to install persistent filters: ")
		if readLine(r) != "LOCK" {
			fmt.Println("Cancelled; no changes")
			return
		}
		if e := installNetwork(a, server); e != nil {
			fmt.Println("NETWORK LOCK FAILED (transaction rolled back):", e)
			os.Exit(1)
		}
		n, e := networkCount()
		if e != nil || n != 3 {
			fmt.Printf("NETWORK LOCK NOT VERIFIED (%d/3): %v. Use UNLOCK-NETWORK.cmd to recover.\n", n, e)
			os.Exit(1)
		}
		fmt.Println(color("1;32", "  WFP LOCK INSTALLED 3/3 | packet test still required"))
		fmt.Println("  Closing the guard or cancelling the watchdog WILL NOT remove the network lock.")
	}
	active := *mode == "on"
	if *mode == "ask" {
		fmt.Print("  Enable bound TCP health checks? [Y/n]: ")
		s := strings.ToLower(readLine(r))
		active = s == "" || s == "y" || s == "yes"
	}
	if !routeOK(a) {
		fmt.Println("  WARNING: IPv4 routes are not currently on this adapter.")
	}
	m, _, u := scanClaude(own, false, true)
	fmt.Printf("\n  Adapter       : %s\n  Poll interval : %v\n  Active probe  : %v\n  Claude processes: %d\n  Uninspectable : %d\n  Mode          : %s\n", a.name, *interval, active, m, u, map[bool]string{true: "DRY RUN (no termination)", false: "ENFORCE (forced termination)"}[*dry])
	fmt.Println("  Scope         : Claude CLI + Desktop / current Windows session")
	if *strict {
		fmt.Println("  Network       : persistent WFP lock installed (beta; not traffic-validated)")
	} else {
		fmt.Println("  Network       : watchdog only; no network lock installed by this run")
	}
	fmt.Println("  Warning       : forced termination may interrupt work.")
	if !*yes {
		fmt.Print("\n  Type START to arm (Ctrl+C to cancel): ")
		if readLine(r) != "START" {
			fmt.Println("Cancelled")
			return
		}
	}
	if root, e := os.UserConfigDir(); e == nil {
		dir := filepath.Join(root, "TunnelGuard")
		if os.MkdirAll(dir, 0700) == nil {
			path := filepath.Join(dir, "guard.log")
			if st, e := os.Stat(path); e == nil && st.Size() > 2*1024*1024 {
				os.Remove(path + ".1")
				os.Rename(path, path+".1")
			}
			logfile, _ = os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if logfile != nil {
				defer logfile.Close()
				fmt.Println("  Log:", path)
			}
		}
	}
	logf("ARMED | adapter=%s | probe=%v | dry-run=%v", a.name, active, *dry)
	t := time.NewTicker(*interval)
	defer t.Stop()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	type result struct {
		gen  uint64
		ok   bool
		when time.Time
	}
	ch := make(chan result, 1)
	var g gate
	var pending bool
	var nextProbe, lastBeat, lastScan, lastLoop time.Time
	previous := ""
	total := 0
	detected, inaccessible := 0, 0
	var lastDisplay, lastPolicy time.Time
	policyOK := true
	// Preflight before enforcement so a healthy connection does not kill running Claude at startup.
	if cur, err := findAdapter(a.id); err == nil && routeOK(cur) {
		idx := cur.index
		now := time.Now()
		g.observe(now, idx)
		healthy := !active || probe(idx)
		if fresh, err := findAdapter(a.id); err == nil && fresh.index == idx && routeOK(fresh) {
			if healthy {
				g.since = now.Add(-500 * time.Millisecond)
				if active {
					g.result(g.generation, true, time.Now())
				}
			}
		} else {
			g.observe(time.Now(), 0)
		}
	}
	for {
		now := time.Now()
		if !lastLoop.IsZero() && now.Sub(lastLoop) > 2*time.Second {
			g.observe(now, 0)
			nextProbe = time.Time{}
		}
		lastLoop = now
		current, e := findAdapter(a.id)
		idx := uint32(0)
		if e == nil && routeOK(current) {
			idx = current.index
		}
		old := g.generation
		g.observe(now, idx)
		if old != g.generation {
			nextProbe = time.Time{}
		}
		select {
		case p := <-ch:
			pending = false
			g.result(p.gen, p.ok, p.when)
		default:
		}
		if idx != 0 && active && !pending && !now.Before(nextProbe) {
			pending = true
			nextProbe = now.Add(1000 * time.Millisecond)
			gen := g.generation
			go func(i uint32) { ok := probe(i); ch <- result{gen, ok, time.Now()} }(idx)
		}
		good, state := g.status(time.Now(), active)
		if *strict {
			if now.Sub(lastPolicy) >= time.Second || lastPolicy.IsZero() {
				n, e := networkCount()
				policyOK = e == nil && n == 3
				lastPolicy = now
			}
			if !policyOK {
				good = false
				state = "WFP LOCK LOST"
			}
		}
		if state != previous || now.Sub(lastBeat) > 30*time.Second {
			logf("[%s] %s | stopped total=%d", state, map[bool]string{true: "Claude permitted", false: "Claude blocked"}[good], total)
			previous = state
			lastBeat = now
		}
		if !good || now.Sub(lastScan) > 2*time.Second {
			m, k, u := scanClaude(own, !good, *dry)
			total += k
			detected, inaccessible = m-k, u
			lastScan = now
		}
		if now.Sub(lastDisplay) >= time.Second || lastDisplay.IsZero() {
			statusLine(state, *dry, *strict, policyOK, detected, total, inaccessible, *interval)
			lastDisplay = now
		}
		select {
		case <-sig:
			logf("WATCHDOG STOPPED | stopped total=%d", total)
			if *strict {
				fmt.Println("Persistent WFP lock remains. Use UNLOCK-NETWORK.cmd to remove it.")
			}
			return
		case <-t.C:
		}
	}
}
