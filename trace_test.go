//go:build !windows

package main

import (
	"net"
	"testing"
)

func TestParseMacTraceroute(t *testing.T) {
	out := `traceroute to 10.107.42.185 (10.107.42.185), 30 hops max, 72 byte packets
 1  10.192.152.155  1.512 ms  1.201 ms
 2  10.156.28.211  3.002 ms  2.950 ms
 3  * 10.18.9.168  9.871 ms
 4  10.108.199.229  12.334 ms  11.902 ms
 5  10.107.42.185  13.001 ms  12.877 ms
`
	h, ok := parseTraceroute(out, net.ParseIP("10.107.42.185").To4())
	if !ok || len(h) != 5 || h[2].IP.String() != "10.18.9.168" {
		t.Fatalf("falsch: ok=%v %+v", ok, h)
	}
	out2 := `traceroute to 10.107.42.185 (10.107.42.185), 30 hops max, 72 byte packets
 1  10.192.152.155  1.512 ms  1.201 ms
 2  10.156.28.211  3.002 ms !N  2.950 ms !N
`
	h, ok = parseTraceroute(out2, net.ParseIP("10.107.42.185").To4())
	if ok || len(h) != 2 || h[1].Note == "" {
		t.Fatalf("falsch2: ok=%v %+v", ok, h)
	}
	out3 := " 1  10.192.152.155  1 ms\n 2  * *\n 3  * *\n"
	h, ok = parseTraceroute(out3, net.ParseIP("10.107.42.185").To4())
	if ok || len(h) != 1 {
		t.Fatalf("falsch3: %+v", h)
	}
	if parseUptime("3 days, 4:26:31") != 3*86400+4*3600+26*60+31 || parseUptime("12 min") != 720 || parseUptime("1 day, 20:28") != 86400+20*3600+28*60 {
		t.Fatal("uptime")
	}
}
