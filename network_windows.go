//go:build windows && amd64

package main

// Native x64 WFP ABI (fwpmtypes.h, fwptypes.h). No driver or PowerShell firewall
// policy changes are required. This experimental packet lock is system-wide.
import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

var wfp = syscall.NewLazyDLL("fwpuclnt.dll")
var convertLuid = iphlp.NewProc("ConvertInterfaceIndexToLuid")

type wGuid = syscall.GUID

func guid(s string) (g wGuid) {
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		panic("invalid internal GUID: " + s)
	}
	g.Data1 = binary.BigEndian.Uint32(b[:4])
	g.Data2 = binary.BigEndian.Uint16(b[4:6])
	g.Data3 = binary.BigEndian.Uint16(b[6:8])
	copy(g.Data4[:], b[8:])
	return
}

var (
	layer4    = guid("1e5c9fae-8a84-4135-a331-950b54229ecd")
	layer6    = guid("a3b3ab6b-3564-488c-9117-f34e82142763")
	keyIndex  = guid("667fd755-d695-434a-8af5-d3835a1259bc")
	keyLuid   = guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4")
	keyRemote = guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
	keyFlags  = guid("632ce23b-5167-435c-86d7-e903684aa80c")
	lockSub   = guid("4668b5db-7fbf-4a5e-a347-288690a73f30")
	lockKeys  = []wGuid{guid("4668b5db-7fbf-4a5e-a347-288690a73f31"), guid("4668b5db-7fbf-4a5e-a347-288690a73f32"), guid("4668b5db-7fbf-4a5e-a347-288690a73f33")}
)

const (
	fwpU32           = 3
	fwpU64           = 4
	matchNE          = 10
	matchNoFlags     = 8
	flagPersistent   = 1
	flagHardBlock    = 8
	actionBlock      = 0x1001
	filterNotFound   = 0x80320003
	sublayerNotFound = 0x80320007
	alreadyExists    = 0x80320009
)

type wDisplay struct{ Name, Desc *uint16 }
type wBlob struct {
	Size uint32
	Data *byte
}
type wValue struct {
	Type uint32
	Data uint64
}
type wCond struct {
	Key   wGuid
	Match uint32
	Value wValue
}
type wAction struct {
	Type uint32
	Key  wGuid
}
type wSub struct {
	Key      wGuid
	Display  wDisplay
	Flags    uint32
	Provider *wGuid
	Data     wBlob
	Weight   uint16
}
type wFilter struct {
	Key             wGuid
	Display         wDisplay
	Flags           uint32
	Provider        *wGuid
	Data            wBlob
	Layer, Sub      wGuid
	Weight          wValue
	Count           uint32
	Conditions      *wCond
	Action          wAction
	Context         [2]uint64
	Reserved        *wGuid
	ID              uint64
	EffectiveWeight wValue
}

func abiOK() bool {
	var f wFilter
	return unsafe.Sizeof(f) == 200 && unsafe.Offsetof(f.Conditions) == 120 && unsafe.Offsetof(f.Action) == 128 && unsafe.Offsetof(f.Context) == 152 && unsafe.Sizeof(wCond{}) == 40 && unsafe.Sizeof(wSub{}) == 72 && unsafe.Sizeof(wValue{}) == 16
}
func wc(name string, args ...uintptr) uint32 {
	r, _, _ := wfp.NewProc(name).Call(args...)
	return uint32(r)
}
func werr(name string, code uint32) error {
	if code == 0 {
		return nil
	}
	return fmt.Errorf("%s: 0x%08X (run elevated; check Base Filtering Engine)", name, code)
}
func engine() (syscall.Handle, error) {
	if !abiOK() {
		return 0, fmt.Errorf("unsupported WFP ABI")
	}
	var h syscall.Handle
	// RPC_C_AUTHN_WINNT, a normal (non-dynamic) session.
	// Pass direct pointer conversions at the syscall boundary.
	r, _, _ := wfp.NewProc("FwpmEngineOpen0").Call(0, 10, 0, 0, uintptr(unsafe.Pointer(&h)))
	return h, werr("FwpmEngineOpen0", uint32(r))
}
func closeEngine(h syscall.Handle) { wc("FwpmEngineClose0", uintptr(h)) }
func txn(h syscall.Handle, fn func() error) error {
	if e := werr("begin transaction", wc("FwpmTransactionBegin0", uintptr(h), 0)); e != nil {
		return e
	}
	committed := false
	defer func() {
		if !committed {
			wc("FwpmTransactionAbort0", uintptr(h))
		}
	}()
	if e := fn(); e != nil {
		return e
	}
	if e := werr("commit transaction", wc("FwpmTransactionCommit0", uintptr(h))); e != nil {
		return e
	}
	committed = true
	return nil
}
func deleteOwned(h syscall.Handle) error {
	for i := range lockKeys {
		r, _, _ := wfp.NewProc("FwpmFilterDeleteByKey0").Call(uintptr(h), uintptr(unsafe.Pointer(&lockKeys[i])))
		if r != 0 && uint32(r) != filterNotFound {
			return werr("delete own filter", uint32(r))
		}
	}
	return nil
}
func unlockNetwork() error {
	h, e := engine()
	if e != nil {
		return e
	}
	defer closeEngine(h)
	return txn(h, func() error {
		if e := deleteOwned(h); e != nil {
			return e
		}
		r, _, _ := wfp.NewProc("FwpmSubLayerDeleteByKey0").Call(uintptr(h), uintptr(unsafe.Pointer(&lockSub)))
		if r != 0 && uint32(r) != sublayerNotFound {
			return werr("delete own sublayer", uint32(r))
		}
		return nil
	})
}
func networkCount() (int, error) {
	h, e := engine()
	if e != nil {
		return 0, e
	}
	defer closeEngine(h)
	n := 0
	for i := range lockKeys {
		var p *wFilter
		r, _, _ := wfp.NewProc("FwpmFilterGetByKey0").Call(uintptr(h), uintptr(unsafe.Pointer(&lockKeys[i])), uintptr(unsafe.Pointer(&p)))
		if uint32(r) == filterNotFound {
			continue
		}
		if r != 0 {
			return n, werr("read own filter", uint32(r))
		}
		if p == nil {
			return n, fmt.Errorf("WFP returned null filter")
		}
		expected := layer4
		count := uint32(3)
		if i == 2 {
			expected = layer6
			count = 1
		}
		valid := p.Sub == lockSub && p.Layer == expected && p.Action.Type == actionBlock && p.Flags&flagPersistent != 0 && p.Flags&0x20 == 0 && p.Count == count
		wfp.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&p)))
		if !valid {
			return n, fmt.Errorf("own WFP filter %d has unexpected or disabled state", i+1)
		}
		n++
	}
	return n, nil
}
func c32(k wGuid, m uint32, v uint32) wCond { return wCond{k, m, wValue{fwpU32, uint64(v)}} }
func installNetwork(a adapter, server netip.Addr) error {
	if !routeOK(a) || !vpnNamed(a) {
		return fmt.Errorf("connect selected full-tunnel OpenVPN first")
	}
	outer, e := best(server.String())
	if e != nil || outer == 0 || outer == a.index {
		return fmt.Errorf("server address must have a route outside the selected tunnel")
	}
	var luid uint64
	r, _, _ := convertLuid.Call(uintptr(a.index), uintptr(unsafe.Pointer(&luid)))
	if r != 0 || luid == 0 {
		return fmt.Errorf("could not resolve adapter LUID: %d", r)
	}
	// Keep the UINT64 union pointer stable throughout the transaction.
	var pin runtime.Pinner
	pin.Pin(&luid)
	defer pin.Unpin()
	ip := server.As4()
	remote := binary.BigEndian.Uint32(ip[:]) // WFP IPv4 integers are host order.
	loop := c32(keyFlags, matchNoFlags, 1)
	conds := [][]wCond{
		{c32(keyIndex, matchNE, a.index), c32(keyRemote, matchNE, remote), loop},
		{{keyLuid, matchNE, wValue{fwpU64, uint64(uintptr(unsafe.Pointer(&luid)))}}, c32(keyRemote, matchNE, remote), loop},
		{loop},
	}
	h, e := engine()
	if e != nil {
		return e
	}
	defer closeEngine(h)
	e = txn(h, func() error {
		// Replace our previous rules atomically. Never touch third-party filters.
		if e := deleteOwned(h); e != nil {
			return e
		}
		name, _ := syscall.UTF16PtrFromString("TunnelGuard - strict packet lock")
		sub := wSub{Key: lockSub, Display: wDisplay{Name: name}, Flags: flagPersistent, Weight: 0xefff}
		r, _, _ := wfp.NewProc("FwpmSubLayerAdd0").Call(uintptr(h), uintptr(unsafe.Pointer(&sub)), 0)
		if r != 0 && uint32(r) != alreadyExists {
			return werr("add sublayer", uint32(r))
		}
		names := []string{"TunnelGuard block non-VPN IPv4 egress index", "TunnelGuard block non-VPN IPv4 source interface", "TunnelGuard block non-loopback IPv6"}
		for i := range conds {
			n, _ := syscall.UTF16PtrFromString(names[i])
			layer := layer4
			if i == 2 {
				layer = layer6
			}
			f := wFilter{Key: lockKeys[i], Display: wDisplay{Name: n}, Flags: flagPersistent | flagHardBlock, Layer: layer, Sub: lockSub, Count: uint32(len(conds[i])), Conditions: &conds[i][0], Action: wAction{Type: actionBlock}}
			r, _, _ := wfp.NewProc("FwpmFilterAdd0").Call(uintptr(h), uintptr(unsafe.Pointer(&f)), 0, 0)
			runtime.KeepAlive(conds)
			runtime.KeepAlive(n)
			if r != 0 {
				return werr(names[i], uint32(r))
			}
		}
		return nil
	})
	runtime.KeepAlive(luid)
	return e
}
