//go:build windows

package main

// ICMP über die Windows-API (iphlpapi.dll / IcmpSendEcho).
// Funktioniert ohne Administrator-Rechte – gleiche Technik wie ping.exe/tracert.exe.

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"time"
	"unsafe"
)

var (
	modIphlpapi      = syscall.NewLazyDLL("iphlpapi.dll")
	procIcmpCreate   = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmpClose    = modIphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho = modIphlpapi.NewProc("IcmpSendEcho")
)


type ipOptionInformation struct {
	Ttl         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

// Windows: eigener paralleler Traceroute (siehe monitor.go)
func platformTraceroute(dst net.IP) ([]traceHop, bool, bool) { return nil, false, false }

var icmpPayload = []byte("HB9TVP-AREDN-TRACE-0123456789abc") // 32 Bytes

// icmpEcho sendet ein ICMP Echo Request mit gegebener TTL und wartet auf Antwort.
func icmpEcho(dst net.IP, ttl int, timeout time.Duration) (echoResult, error) {
	ip4 := dst.To4()
	if ip4 == nil {
		return echoResult{}, errors.New("nur IPv4 wird unterstützt")
	}
	h, _, err := procIcmpCreate.Call()
	if h == 0 || h == ^uintptr(0) {
		return echoResult{}, err
	}
	defer procIcmpClose.Call(h)

	addr := binary.LittleEndian.Uint32(ip4) // Bytes in Netzwerk-Reihenfolge im Speicher
	opt := ipOptionInformation{Ttl: uint8(ttl)}
	reply := make([]byte, 128+len(icmpPayload)+8)
	ms := timeout.Milliseconds()
	if ms < 100 {
		ms = 100
	}
	n, _, callErr := procIcmpSendEcho.Call(
		h,
		uintptr(addr),
		uintptr(unsafe.Pointer(&icmpPayload[0])), uintptr(len(icmpPayload)),
		uintptr(unsafe.Pointer(&opt)),
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)),
		uintptr(ms),
	)
	res := echoResult{
		From:   net.IPv4(reply[0], reply[1], reply[2], reply[3]).To4(),
		Status: binary.LittleEndian.Uint32(reply[4:8]),
		RTT:    time.Duration(binary.LittleEndian.Uint32(reply[8:12])) * time.Millisecond,
	}
	if n == 0 {
		if res.From.Equal(net.IPv4zero) || res.Status == ipSuccess {
			res.Status = ipReqTimedOut
			if en, ok := callErr.(syscall.Errno); ok && en >= 11000 && en < 11100 {
				res.Status = uint32(en)
			}
		}
	}
	return res, nil
}
