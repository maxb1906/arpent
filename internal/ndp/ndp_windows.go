//go:build windows

package ndp

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpNetTable2 = iphlpapi.NewProc("GetIpNetTable2")
	procFreeMibTable   = iphlpapi.NewProc("FreeMibTable")
)

func table() ([]Neighbor, error) {
	var p *byte
	if r, _, _ := procGetIpNetTable2.Call(uintptr(afInet6), uintptr(unsafe.Pointer(&p))); r != 0 {
		return nil, fmt.Errorf("GetIpNetTable2 : %d", r)
	}
	defer func() { _, _, _ = procFreeMibTable.Call(uintptr(unsafe.Pointer(p))) }()
	n := *(*uint32)(unsafe.Pointer(p))
	b := unsafe.Slice(p, 8+int(n)*rowSize)
	return parseTable2(append([]byte(nil), b...)), nil
}
