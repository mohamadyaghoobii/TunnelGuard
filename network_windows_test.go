//go:build windows && amd64

package main
import "testing"
func TestNativeWFPLayout(t *testing.T) {
	if !abiOK() { t.Fatal("unexpected x64 WFP layout") }
	if layer4.Data1 != 0x1e5c9fae || layer4.Data4 != [8]byte{0xa3, 0x31, 0x95, 0x0b, 0x54, 0x22, 0x9e, 0xcd} { t.Fatal("GUID layout mismatch") }
}
