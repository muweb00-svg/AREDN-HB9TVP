package main

import (
	"net"
	"time"
)

// Status-Codes (Werte wie bei der Windows-API IcmpSendEcho)
const (
	ipSuccess             = 0
	ipDestNetUnreachable  = 11002
	ipDestHostUnreachable = 11003
	ipReqTimedOut         = 11010
	ipTTLExpiredTransit   = 11013
	ipTTLExpiredReassem   = 11014
)

type echoResult struct {
	From   net.IP
	Status uint32
	RTT    time.Duration
}

func (r echoResult) OK() bool { return r.Status == ipSuccess }
