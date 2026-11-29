//go:build !windows

package main

// ICMP für macOS (und Linux): unprivilegierte ICMP-Sockets ("udp4"),
// Fallback auf Raw-Socket ("ip4:icmp"), falls nötig.

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

var (
	icmpSeq     uint32
	icmpID      = os.Getpid() & 0xffff
	icmpPayload = []byte("HB9TVP-AREDN-TRACE-0123456789abc")
)

func listenICMP() (*icmp.PacketConn, bool, error) {
	if c, err := icmp.ListenPacket("udp4", "0.0.0.0"); err == nil {
		return c, false, nil
	}
	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	return c, true, err
}

// embeddedEcho liest ID/Seq aus dem Original-Paket in einer ICMP-Fehlermeldung
func embeddedEcho(data []byte) (id, seq int, ok bool) {
	if len(data) < 20 {
		return 0, 0, false
	}
	ihl := int(data[0]&0x0f) * 4
	if len(data) < ihl+8 || data[ihl] != 8 {
		return 0, 0, false
	}
	return int(binary.BigEndian.Uint16(data[ihl+4:])), int(binary.BigEndian.Uint16(data[ihl+6:])), true
}

func icmpEcho(dst net.IP, ttl int, timeout time.Duration) (echoResult, error) {
	ip4 := dst.To4()
	if ip4 == nil {
		return echoResult{}, errors.New("nur IPv4 wird unterstützt")
	}
	c, raw, err := listenICMP()
	if err != nil {
		return echoResult{}, err
	}
	defer c.Close()
	if p := c.IPv4PacketConn(); p != nil {
		p.SetTTL(ttl)
	}
	seq := int(atomic.AddUint32(&icmpSeq, 1) & 0xffff)
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: icmpID, Seq: seq, Data: icmpPayload}}
	wb, _ := msg.Marshal(nil)
	var to net.Addr = &net.UDPAddr{IP: ip4}
	if raw {
		to = &net.IPAddr{IP: ip4}
	}
	start := time.Now()
	if _, err := c.WriteTo(wb, to); err != nil {
		return echoResult{Status: ipDestNetUnreachable}, nil
	}
	deadline := start.Add(timeout)
	c.SetReadDeadline(deadline)
	rb := make([]byte, 1500)
	for {
		n, peer, err := c.ReadFrom(rb)
		if err != nil {
			return echoResult{Status: ipReqTimedOut}, nil
		}
		rtt := time.Since(start)
		var from net.IP
		switch a := peer.(type) {
		case *net.UDPAddr:
			from = a.IP.To4()
		case *net.IPAddr:
			from = a.IP.To4()
		}
		m, err := icmp.ParseMessage(1, rb[:n])
		if err != nil {
			continue
		}
		switch b := m.Body.(type) {
		case *icmp.Echo:
			if m.Type == ipv4.ICMPTypeEchoReply && b.Seq == seq && (!raw || b.ID == icmpID) {
				return echoResult{From: from, Status: ipSuccess, RTT: rtt}, nil
			}
		case *icmp.TimeExceeded:
			if id, sq, ok := embeddedEcho(b.Data); ok && sq == seq && (!raw || id == icmpID) {
				return echoResult{From: from, Status: ipTTLExpiredTransit, RTT: rtt}, nil
			}
		case *icmp.DstUnreach:
			if id, sq, ok := embeddedEcho(b.Data); ok && sq == seq && (!raw || id == icmpID) {
				st := uint32(ipDestHostUnreachable)
				if m.Code == 0 {
					st = ipDestNetUnreachable
				}
				return echoResult{From: from, Status: st, RTT: rtt}, nil
			}
		}
	}
}

var (
	reTrLine = regexp.MustCompile(`^\s*(\d+)\s+(.*)$`)
	reIPv4   = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
)

// parseTraceroute wertet die Ausgabe von /usr/sbin/traceroute -n aus
func parseTraceroute(out string, dst net.IP) ([]traceHop, bool) {
	var hops []traceHop
	reached := false
	for _, line := range strings.Split(out, "\n") {
		m := reTrLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ttl, _ := strconv.Atoi(m[1])
		h := traceHop{TTL: ttl}
		if ipm := reIPv4.FindStringSubmatch(m[2]); ipm != nil {
			h.IP = net.ParseIP(ipm[1]).To4()
		}
		if strings.Contains(m[2], "!N") || strings.Contains(m[2], "!H") {
			h.Note = "meldet: Ziel unerreichbar (keine Route)"
		}
		if h.IP != nil && h.IP.Equal(dst) {
			h.Reached = true
			h.Note = ""
		}
		hops = append(hops, h)
		if h.Reached {
			reached = true
			break
		}
		if h.Note != "" {
			break
		}
	}
	// nicht antwortende Hops am Ende abschneiden
	for len(hops) > 0 && hops[len(hops)-1].IP == nil {
		hops = hops[:len(hops)-1]
	}
	return hops, reached
}

// platformTraceroute: auf dem Mac das System-Traceroute verwenden (läuft ohne Admin-Rechte).
func platformTraceroute(dst net.IP) ([]traceHop, bool, bool) {
	if runtime.GOOS != "darwin" {
		return nil, false, false
	}
	path := "/usr/sbin/traceroute"
	if _, err := os.Stat(path); err != nil {
		return nil, false, false
	}
	out, _ := exec.Command(path, "-n", "-I", "-q", "2", "-w", "1", "-m", strconv.Itoa(maxHops), dst.String()).Output()
	if len(out) == 0 {
		return nil, false, false
	}
	hops, reached := parseTraceroute(string(out), dst)
	return hops, reached, true
}
