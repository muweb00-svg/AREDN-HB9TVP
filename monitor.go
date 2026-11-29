package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxHops         = 30
	routeCheckEvery = 60 * time.Second
	linkCheckEvery  = 5 * time.Second
	noiseAlarmDB    = 6.0 // Warnung, wenn Noise so viele dB über dem Normalwert liegt
	snrAlarmDB      = 6.0 // Warnung, wenn SNR so viele dB unter dem Normalwert liegt
)

type HopState int

const (
	stUnknown HopState = iota
	stOK
	stLoss
	stDown
	stNoReply
)

type Hop struct {
	TTL        int
	IP         net.IP
	Name       string
	Extra      string // z.B. "(Ziel – im Traceroute nicht erreicht)"
	Sent, Lost int
	ConsecLoss int
	Down       bool
	FirstLoss  time.Time
	DownSince  time.Time
	Outages    int
	DownTotal  time.Duration
	LastRTT    time.Duration
	LastOK     bool
	LastErr    string
	Link       string
	// Knotendaten (sysinfo.json)
	Uptime           string
	UptimeSec        int64
	UptimeAt         time.Time
	Reboots          int
	Channel          string
	CheckAfterOutage bool
}

type HopView struct {
	Hop, IP, Name, Status, RTT, Loss, Outages, DownTotal, Link, Uptime, Channel string
	State                                                     HopState
}

type Config struct {
	Start, End string
	Interval   time.Duration
	Threshold  int
	LinkInfo   bool
	LogDir     string
}

type traceHop struct {
	TTL     int
	IP      net.IP
	Name    string
	Note    string
	Reached bool
}

type traceResult struct {
	Reason  string
	Hops    []traceHop
	Reached bool
}

type linkResult struct {
	TTL       int
	IP        string
	OK        bool
	Node      string
	UptimeStr string
	UptimeSec int64
	Channel   string
	Load      string
	Text      string
	Rows      [][]string
	Samples   []linkSample
}

type Monitor struct {
	cfg       Config
	dst       net.IP
	startIP   net.IP
	hops      []*Hop
	fullPath  []string
	evFile    *os.File
	pingFile  *os.File
	linkFile  *os.File
	nodeFile  *os.File
	base      map[string]*baseline
	startName string
	EventPath string
	onEvent   func(string)
	onUpdate  func([]HopView, string)
	names     sync.Map
	started   time.Time
	rounds    int
}

// ---------------------------------------------------------------- Hilfsfunktionen

func resolveIPv4(s string) (net.IP, error) {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, nil
		}
		return nil, fmt.Errorf("%s ist keine IPv4-Adresse", s)
	}
	ips, err := net.LookupIP(s)
	if err != nil {
		return nil, fmt.Errorf("Name %q kann nicht aufgelöst werden: %v", s, err)
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, nil
		}
	}
	return nil, fmt.Errorf("keine IPv4-Adresse für %q gefunden", s)
}

func (m *Monitor) lookupName(ip net.IP) string {
	if ip == nil {
		return ""
	}
	key := ip.String()
	if v, ok := m.names.Load(key); ok {
		return v.(string)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	name := ""
	if n, err := net.DefaultResolver.LookupAddr(ctx, key); err == nil && len(n) > 0 {
		name = strings.TrimSuffix(n[0], ".")
	}
	m.names.Store(key, name)
	return name
}

func ipStr(ip net.IP) string {
	if ip == nil {
		return "*"
	}
	return ip.String()
}

func fmtDur(d time.Duration) string {
	d = d.Round(time.Second)
	h := int(d.Hours())
	mi := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh %02dm %02ds", h, mi, s)
	}
	if mi > 0 {
		return fmt.Sprintf("%dm %02ds", mi, s)
	}
	return fmt.Sprintf("%ds", s)
}

func fmtRTT(d time.Duration) string {
	if d < time.Millisecond {
		return "<1 ms"
	}
	return fmt.Sprintf("%d ms", d.Milliseconds())
}

func hopLabel(h *Hop) string {
	n := h.Name
	if n == "" {
		n = h.Extra
	}
	if n != "" {
		return fmt.Sprintf("Hop %d %s (%s)", h.TTL, ipStr(h.IP), n)
	}
	return fmt.Sprintf("Hop %d %s", h.TTL, ipStr(h.IP))
}

// ---------------------------------------------------------------- Erzeugen

func NewMonitor(cfg Config, onEvent func(string), onUpdate func([]HopView, string)) (*Monitor, error) {
	if cfg.End == "" {
		return nil, errors.New("Bitte IP Ende eingeben")
	}
	dst, err := resolveIPv4(cfg.End)
	if err != nil {
		return nil, err
	}
	m := &Monitor{cfg: cfg, dst: dst, onEvent: onEvent, onUpdate: onUpdate, base: map[string]*baseline{}}
	if cfg.Start != "" {
		if m.startIP, err = resolveIPv4(cfg.Start); err != nil {
			return nil, err
		}
	}
	if m.cfg.Threshold < 1 {
		m.cfg.Threshold = 1
	}
	if m.cfg.Interval < time.Second {
		m.cfg.Interval = time.Second
	}
	if err := os.MkdirAll(cfg.LogDir, 0o755); err != nil {
		return nil, fmt.Errorf("Log-Ordner kann nicht angelegt werden: %v", err)
	}
	base := filepath.Join(cfg.LogDir, "trace_"+time.Now().Format("2006-01-02_15-04-05")+"_"+strings.ReplaceAll(dst.String(), ".", "-"))
	m.EventPath = base + ".log"
	if m.evFile, err = os.Create(m.EventPath); err != nil {
		return nil, err
	}
	if m.pingFile, err = os.Create(base + "_ping.csv"); err != nil {
		return nil, err
	}
	m.pingFile.WriteString("\xEF\xBB\xBF") // BOM, damit Excel Umlaute richtig zeigt
	if cfg.LinkInfo {
		if m.linkFile, err = os.Create(base + "_links.csv"); err != nil {
			return nil, err
		}
		m.linkFile.WriteString("\xEF\xBB\xBF")
		m.linkFile.WriteString("Datum;Zeit;Hop;Knoten;Knoten-IP;Richtung;Nachbar-IP;Nachbar;Typ;Signal dBm;Noise dBm;SNR dB;Weitere Felder\r\n")
		if m.nodeFile, err = os.Create(base + "_knoten.csv"); err != nil {
			return nil, err
		}
		m.nodeFile.WriteString("\xEF\xBB\xBF")
		m.nodeFile.WriteString("Datum;Zeit;Hop;Knoten;IP;Uptime;Uptime Sekunden;Kanal;Load\r\n")
	}
	return m, nil
}

func (m *Monitor) event(msg string) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	for _, l := range strings.Split(msg, "\n") {
		line := ts + "  " + l
		if m.evFile != nil {
			m.evFile.WriteString(line + "\r\n")
		}
		if m.onEvent != nil {
			m.onEvent(line)
		}
	}
}

// ---------------------------------------------------------------- Traceroute

func probeHop(dst net.IP, ttl, tries int, gap time.Duration) traceHop {
	h := traceHop{TTL: ttl}
	for try := 0; try < tries; try++ {
		if try > 0 && gap > 0 {
			time.Sleep(gap)
		}
		r, err := icmpEcho(dst, ttl, 1500*time.Millisecond)
		if err != nil {
			continue
		}
		switch r.Status {
		case ipSuccess:
			h.IP, h.Reached = r.From, true
		case ipTTLExpiredTransit, ipTTLExpiredReassem:
			h.IP = r.From
		case ipDestHostUnreachable, ipDestNetUnreachable:
			if !r.From.Equal(net.IPv4zero) {
				h.IP = r.From
				h.Note = "meldet: Ziel unerreichbar (keine Route)"
			}
		}
		if h.IP != nil {
			break
		}
	}
	return h
}

func traceroute(dst net.IP) ([]traceHop, bool) {
	if hops, reached, ok := platformTraceroute(dst); ok {
		return hops, reached
	}
	// 1. Durchgang: alle TTL parallel (schnell)
	res := make([]traceHop, maxHops)
	var wg sync.WaitGroup
	for ttl := 1; ttl <= maxHops; ttl++ {
		wg.Add(1)
		go func(ttl int) { defer wg.Done(); res[ttl-1] = probeHop(dst, ttl, 2, 0) }(ttl)
	}
	wg.Wait()
	cut := func() ([]traceHop, bool) {
		for i, h := range res {
			if h.Reached {
				return res[:i+1], true
			}
			if h.Note != "" { // Router meldet "unerreichbar" – dahinter geht nichts mehr
				return res[:i+1], false
			}
		}
		last := -1
		for i, h := range res {
			if h.IP != nil {
				last = i
			}
		}
		return res[:last+1], false
	}
	hops, reached := cut()
	if reached {
		return hops, true
	}
	// 2. Durchgang: fehlende Hops langsam einzeln nachfragen
	// (Router begrenzen ICMP-Fehlermeldungen pro Sekunde)
	limit := len(hops) + 3
	if limit > maxHops {
		limit = maxHops
	}
	for i := 0; i < limit; i++ {
		if res[i].IP != nil && res[i].Note == "" {
			continue
		}
		time.Sleep(500 * time.Millisecond)
		h := probeHop(dst, i+1, 4, 700*time.Millisecond)
		if h.IP != nil {
			res[i] = h
		}
		if h.Reached || h.Note != "" {
			break
		}
	}
	return cut()
}

func (m *Monitor) doTrace(reason string) traceResult {
	hops, reached := traceroute(m.dst)
	var wg sync.WaitGroup
	for i := range hops {
		if hops[i].IP == nil {
			continue
		}
		wg.Add(1)
		go func(i int) { defer wg.Done(); hops[i].Name = m.lookupName(hops[i].IP) }(i)
	}
	wg.Wait()
	return traceResult{Reason: reason, Hops: hops, Reached: reached}
}

func pathOf(tr traceResult) []string {
	p := make([]string, len(tr.Hops))
	for i, h := range tr.Hops {
		p[i] = ipStr(h.IP)
	}
	return p
}

func samePath(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] && a[i] != "*" && b[i] != "*" { // "*" = Hop hat nur kurz nicht geantwortet
			return false
		}
	}
	return true
}

func (m *Monitor) logTrace(tr traceResult) {
	state := "Ziel erreicht"
	if !tr.Reached {
		state = "Ziel NICHT erreicht"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "TRACEROUTE (%s) → %s: %s", tr.Reason, m.dst, state)
	if len(tr.Hops) == 0 {
		b.WriteString("\n      keine einzige Antwort – schon der erste Hop antwortet nicht")
	}
	for _, h := range tr.Hops {
		fmt.Fprintf(&b, "\n      Hop %2d  %-15s %s  %s", h.TTL, ipStr(h.IP), h.Name, h.Note)
	}
	if !tr.Reached && len(tr.Hops) > 0 {
		l := tr.Hops[len(tr.Hops)-1]
		if l.Note != "" {
			fmt.Fprintf(&b, "\n      → Hop %d %s %s hat KEINE ROUTE mehr zum Ziel", l.TTL, ipStr(l.IP), l.Name)
		} else {
			fmt.Fprintf(&b, "\n      → Traceroute endet nach Hop %d %s %s", l.TTL, ipStr(l.IP), l.Name)
		}
	}
	m.event(b.String())
}

// applyTrace übernimmt einen Traceroute als neue Liste der überwachten Hops.
func (m *Monitor) applyTrace(tr traceResult, initial bool) {
	m.fullPath = pathOf(tr)
	th := tr.Hops
	if m.startIP != nil {
		idx := -1
		for i, h := range th {
			if h.IP != nil && h.IP.Equal(m.startIP) {
				idx = i
			}
		}
		if idx < 0 && m.startName != "" {
			for i, h := range th {
				if h.IP != nil && normName(h.Name) == m.startName {
					idx = i
					if initial {
						m.event(fmt.Sprintf("       IP Start %s = Knoten %s (im Pfad als Hop %d %s)", m.startIP, m.startName, h.TTL, h.IP))
					}
				}
			}
		}
		if idx >= 0 {
			th = th[idx:]
		} else {
			m.event(fmt.Sprintf("WARNUNG: IP Start %s kommt im Pfad nicht vor – es werden alle Hops ab diesem PC überwacht.", m.startIP))
		}
	}
	old := map[string]*Hop{}
	for _, h := range m.hops {
		old[fmt.Sprintf("%d/%s", h.TTL, ipStr(h.IP))] = h
	}
	var hops []*Hop
	for _, t := range th {
		if h, ok := old[fmt.Sprintf("%d/%s", t.TTL, ipStr(t.IP))]; ok {
			hops = append(hops, h)
			continue
		}
		hops = append(hops, &Hop{TTL: t.TTL, IP: t.IP, Name: t.Name, UptimeSec: -1})
	}
	if !tr.Reached {
		ttl := 1
		if len(tr.Hops) > 0 {
			ttl = tr.Hops[len(tr.Hops)-1].TTL + 1
		}
		hops = append(hops, &Hop{TTL: ttl, IP: m.dst, Name: m.lookupName(m.dst), Extra: "Ziel – im Traceroute nicht erreicht", UptimeSec: -1})
	}
	m.hops = hops
	m.writePingHeader(initial)
}

func (m *Monitor) handleTrace(tr traceResult) {
	path := pathOf(tr)
	if tr.Reason == "Unterbruch" && tr.Reached && m.firstDown() < 0 && samePath(path, m.fullPath) {
		return // Unterbruch war schon vorbei, als der Traceroute fertig wurde
	}
	if tr.Reached && samePath(path, m.fullPath) {
		if tr.Reason != "Routine" {
			m.logTrace(tr)
		}
		return
	}
	m.logTrace(tr)
	if tr.Reached {
		m.event("ROUTE GEÄNDERT! Ab jetzt wird die neue Route überwacht.")
		m.applyTrace(tr, false)
		m.publish()
	}
}

// ---------------------------------------------------------------- Ping-Runde

func (m *Monitor) pingRound() (changed, anyDown bool) {
	timeout := m.cfg.Interval * 9 / 10
	if timeout > 2*time.Second {
		timeout = 2 * time.Second
	}
	res := make([]*echoResult, len(m.hops))
	var wg sync.WaitGroup
	for i, h := range m.hops {
		if h.IP == nil {
			continue
		}
		wg.Add(1)
		go func(i int, ip net.IP) {
			defer wg.Done()
			r, err := icmpEcho(ip, 128, timeout)
			if err != nil {
				r = echoResult{Status: ipReqTimedOut}
			}
			res[i] = &r
		}(i, h.IP)
	}
	wg.Wait()
	now := time.Now()
	m.rounds++

	for i, h := range m.hops {
		if h.IP == nil {
			continue
		}
		r := res[i]
		h.Sent++
		if r.OK() {
			h.LastOK, h.LastRTT, h.ConsecLoss = true, r.RTT, 0
			if h.Down {
				h.Down = false
				d := now.Sub(h.DownSince)
				h.DownTotal += d
				m.event(fmt.Sprintf("WIEDER OK   %s  – Unterbruch dauerte %s", hopLabel(h), fmtDur(d)))
				changed = true
			}
		} else {
			h.Lost++
			h.LastOK = false
			if reason := m.lossReason(r); h.ConsecLoss == 0 || !strings.Contains(h.LastErr, "KEINE ROUTE") || strings.Contains(reason, "KEINE ROUTE") {
				h.LastErr = reason
			}
			if h.ConsecLoss == 0 {
				h.FirstLoss = now
			}
			h.ConsecLoss++
			if !h.Down && h.ConsecLoss >= m.cfg.Threshold {
				h.Down = true
				h.DownSince = h.FirstLoss
				h.Outages++
				h.CheckAfterOutage = true
				m.event(fmt.Sprintf("AUSFALL     %s  – seit %s (%d Pakete verloren, %s)", hopLabel(h), h.FirstLoss.Format("15:04:05"), h.ConsecLoss, h.LastErr))
				changed = true
			}
		}
	}
	if changed {
		m.event(m.pathSummary())
	}
	m.writePingRow(now, res)
	for _, h := range m.hops {
		if h.Down {
			anyDown = true
		}
	}
	m.publish()
	return
}

// lossReason beschreibt, warum ein Ping verloren ging.
func (m *Monitor) lossReason(r *echoResult) string {
	if (r.Status == ipDestNetUnreachable || r.Status == ipDestHostUnreachable) && r.From != nil && !r.From.Equal(net.IPv4zero) {
		who := r.From.String()
		for _, h := range m.hops {
			if h.IP != nil && h.IP.Equal(r.From) {
				who = hopLabel(h)
			}
		}
		if n := m.lookupName(r.From); n != "" && !strings.Contains(who, n) {
			who += " " + n
		}
		return who + " meldet: KEINE ROUTE zum Ziel"
	}
	return "keine Antwort (Timeout)"
}

func (m *Monitor) firstDown() int {
	for i, h := range m.hops {
		if h.Down {
			return i
		}
	}
	return -1
}

func (m *Monitor) pathSummary() string {
	var b strings.Builder
	b.WriteString("PFAD:")
	for _, h := range m.hops {
		s := "OK"
		if h.IP == nil {
			s = "?"
		} else if h.Down {
			s = "--"
		}
		fmt.Fprintf(&b, " %d:%s", h.TTL, s)
	}
	fd := m.firstDown()
	if fd < 0 {
		b.WriteString("   → alle Hops erreichbar")
		return b.String()
	}
	cur := m.hops[fd]
	if fd == 0 {
		if m.startIP != nil {
			fmt.Fprintf(&b, "\n      → UNTERBRUCH vor dem ersten überwachten Hop: %s", hopLabel(cur))
		} else {
			fmt.Fprintf(&b, "\n      → UNTERBRUCH zwischen diesem PC und %s", hopLabel(cur))
		}
	} else {
		prev := m.hops[fd-1]
		fmt.Fprintf(&b, "\n      → UNTERBRUCH zwischen %s und %s", hopLabel(prev), hopLabel(cur))
		if prev.Link != "" {
			fmt.Fprintf(&b, "\n      → letzte Linkdaten Hop %d → Hop %d: %s", prev.TTL, cur.TTL, strings.TrimSuffix(prev.Link, "  (alt)"))
		}
	}
	var later []string
	for _, h := range m.hops[fd+1:] {
		if h.IP != nil && !h.Down {
			later = append(later, strconv.Itoa(h.TTL))
		}
	}
	if len(later) > 0 {
		fmt.Fprintf(&b, "\n      Hinweis: Hop %s weiter hinten noch erreichbar (evtl. andere Route oder Knoten antwortet nur kurz nicht)", strings.Join(later, ","))
	}
	return b.String()
}

// ---------------------------------------------------------------- CSV

func (m *Monitor) writePingHeader(initial bool) {
	var b strings.Builder
	if !initial {
		b.WriteString("\r\n")
	}
	b.WriteString("Datum;Zeit")
	for _, h := range m.hops {
		n := h.Name
		if n == "" {
			n = h.Extra
		}
		fmt.Fprintf(&b, ";Hop%d %s %s", h.TTL, ipStr(h.IP), n)
	}
	b.WriteString("\r\n")
	m.pingFile.WriteString(b.String())
}

func (m *Monitor) writePingRow(now time.Time, res []*echoResult) {
	var b strings.Builder
	b.WriteString(now.Format("2006-01-02;15:04:05"))
	for i, h := range m.hops {
		b.WriteString(";")
		if h.IP == nil || res[i] == nil {
			continue
		}
		if res[i].OK() {
			b.WriteString(strconv.FormatInt(res[i].RTT.Milliseconds(), 10))
		} else if (res[i].Status == ipDestNetUnreachable || res[i].Status == ipDestHostUnreachable) && !res[i].From.Equal(net.IPv4zero) {
			b.WriteString("KEINE ROUTE bei " + res[i].From.String())
		} else {
			b.WriteString("VERLUST")
		}
	}
	b.WriteString("\r\n")
	m.pingFile.WriteString(b.String())
}

// ---------------------------------------------------------------- Anzeige

func (m *Monitor) publish() {
	if m.onUpdate == nil {
		return
	}
	views := make([]HopView, len(m.hops))
	for i, h := range m.hops {
		v := HopView{Hop: strconv.Itoa(h.TTL), IP: ipStr(h.IP), Name: h.Name, Link: h.Link, RTT: "–", Loss: "–", Outages: strconv.Itoa(h.Outages), DownTotal: "–", Uptime: h.Uptime, Channel: h.Channel}
		if h.Reboots > 0 {
			v.Uptime += fmt.Sprintf("  (%d× Neustart!)", h.Reboots)
		}
		if v.Name == "" {
			v.Name = h.Extra
		}
		switch {
		case h.IP == nil:
			v.Status, v.State = "antwortet nicht auf Traceroute", stNoReply
		case h.Sent == 0:
			v.Status, v.State = "warte …", stUnknown
		case h.Down:
			v.Status, v.State = "AUSFALL seit "+h.DownSince.Format("15:04:05"), stDown
			if strings.Contains(h.LastErr, "KEINE ROUTE") {
				v.Status += " – " + h.LastErr
			}
		case !h.LastOK:
			v.Status, v.State = fmt.Sprintf("Verlust (%d)", h.ConsecLoss), stLoss
		default:
			v.Status, v.State = "OK", stOK
		}
		if h.LastOK {
			v.RTT = fmtRTT(h.LastRTT)
		}
		if h.Sent > 0 {
			v.Loss = fmt.Sprintf("%.1f %% (%d/%d)", float64(h.Lost)*100/float64(h.Sent), h.Lost, h.Sent)
		}
		dt := h.DownTotal
		if h.Down {
			dt += time.Since(h.DownSince)
		}
		if dt > 0 {
			v.DownTotal = fmtDur(dt)
		}
		views[i] = v
	}
	status := fmt.Sprintf("Läuft seit %s (%s)  |  Ziel %s  |  ", m.started.Format("15:04:05"), fmtDur(time.Since(m.started)), m.dst)
	if fd := m.firstDown(); fd >= 0 {
		status += "UNTERBRUCH ab " + hopLabel(m.hops[fd])
	} else {
		status += "alle Hops OK"
	}
	m.onUpdate(views, status)
}

// ---------------------------------------------------------------- AREDN Knotendaten (Uptime, Kanal, Links)

type sysinfo struct {
	Node     string                            `json:"node"`
	Sysinfo  map[string]interface{}            `json:"sysinfo"`
	MeshRF   map[string]interface{}            `json:"meshrf"`
	LinkInfo map[string]map[string]interface{} `json:"link_info"`
}

var httpClient = &http.Client{Timeout: 4 * time.Second}

func fetchSysinfo(ip string) (*sysinfo, error) {
	var lastErr error
	for _, u := range []string{
		"http://" + ip + "/cgi-bin/sysinfo.json?link_info=1",
		"http://" + ip + ":8080/cgi-bin/sysinfo.json?link_info=1",
	} {
		resp, err := httpClient.Get(u)
		if err != nil {
			lastErr = err
			continue
		}
		var si sysinfo
		err = json.NewDecoder(resp.Body).Decode(&si)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return &si, nil
	}
	return nil, lastErr
}

var reIfPrefix = regexp.MustCompile(`^(dtdlink|mid\d+|lan|wlan\d*|xlink\d*)\.`)

func normName(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	s = strings.TrimSuffix(s, ".local.mesh")
	return reIfPrefix.ReplaceAllString(s, "")
}

func findLink(si *sysinfo, ip, name string) map[string]interface{} {
	if si == nil || si.LinkInfo == nil || ip == "" {
		return nil
	}
	if v, ok := si.LinkInfo[ip]; ok {
		return v
	}
	if n := normName(name); n != "" {
		for _, v := range si.LinkInfo {
			if hn, ok := v["hostname"].(string); ok && normName(hn) == n {
				return v
			}
		}
	}
	return nil
}

func fieldStr(v map[string]interface{}, key string) string {
	switch x := v[key].(type) {
	case float64:
		return strings.ReplaceAll(strconv.FormatFloat(x, 'f', -1, 64), ".", ",")
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

func fieldNum(v map[string]interface{}, key string) (float64, bool) {
	switch x := v[key].(type) {
	case float64:
		return x, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	}
	return 0, false
}

func snrOf(v map[string]interface{}) string {
	s, ok1 := fieldNum(v, "signal")
	n, ok2 := fieldNum(v, "noise")
	if ok1 && ok2 && s != 0 && n != 0 {
		return strconv.Itoa(int(s - n))
	}
	return ""
}

var knownLinkFields = map[string]bool{"hostname": true, "linkType": true, "signal": true, "noise": true}

// otherFields: alle übrigen Felder (z.B. Babel-Werte) als "key=value", damit nichts verloren geht
func otherFields(v map[string]interface{}) string {
	var keys []string
	for k := range v {
		if !knownLinkFields[k] {
			keys = append(keys, k)
		}
	}
	sortStrings(keys)
	var parts []string
	for _, k := range keys {
		s := fieldStr(v, k)
		if s == "" {
			if b, err := json.Marshal(v[k]); err == nil {
				s = string(b)
			}
		}
		parts = append(parts, k+"="+strings.ReplaceAll(s, ";", ","))
	}
	return strings.Join(parts, " ")
}

func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

func linkText(v map[string]interface{}) string {
	var parts []string
	if t := fieldStr(v, "linkType"); t != "" {
		parts = append(parts, t)
	}
	if s := snrOf(v); s != "" {
		parts = append(parts, fmt.Sprintf("SNR %s dB (S %s / N %s dBm)", s, fieldStr(v, "signal"), fieldStr(v, "noise")))
	}
	return strings.Join(parts, "  ")
}

var (
	reDays = regexp.MustCompile(`(\d+)\s*day`)
	reHMS  = regexp.MustCompile(`(\d+):(\d{2})(?::(\d{2}))?`)
	reMin  = regexp.MustCompile(`(\d+)\s*min`)
)

// parseUptime wandelt AREDN-Uptime ("3 days, 4:26:31", "12 min", Zahl) in Sekunden. -1 = unbekannt
func parseUptime(v interface{}) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case string:
		var sec int64
		found := false
		if m := reDays.FindStringSubmatch(x); m != nil {
			d, _ := strconv.Atoi(m[1])
			sec += int64(d) * 86400
			found = true
		}
		if m := reHMS.FindStringSubmatch(x); m != nil {
			h, _ := strconv.Atoi(m[1])
			mi, _ := strconv.Atoi(m[2])
			s := 0
			if m[3] != "" {
				s, _ = strconv.Atoi(m[3])
			}
			sec += int64(h*3600 + mi*60 + s)
			found = true
		} else if m := reMin.FindStringSubmatch(x); m != nil {
			mi, _ := strconv.Atoi(m[1])
			sec += int64(mi * 60)
			found = true
		}
		if found {
			return sec
		}
	}
	return -1
}

type linkSample struct {
	Key, Dir, NeighborIP, NeighborName string
	Signal, Noise                       float64
	HasRF                               bool
}

type linkReq struct {
	TTL                                    int
	IP, PrevIP, PrevName, NextIP, NextName string
}

type baseline struct {
	noise, snr           float64
	n                    int
	noiseAlarm, snrAlarm bool
}

func (m *Monitor) startLinkFetch(ch chan<- []linkResult) {
	var reqs []linkReq
	var monitored []*Hop
	for _, h := range m.hops {
		if h.IP != nil {
			monitored = append(monitored, h)
		}
	}
	for i, h := range monitored {
		r := linkReq{TTL: h.TTL, IP: h.IP.String()}
		if i > 0 {
			r.PrevIP, r.PrevName = monitored[i-1].IP.String(), monitored[i-1].Name
		}
		if i < len(monitored)-1 {
			r.NextIP, r.NextName = monitored[i+1].IP.String(), monitored[i+1].Name
		}
		reqs = append(reqs, r)
	}
	go func() {
		out := make([]linkResult, len(reqs))
		var wg sync.WaitGroup
		for i, rq := range reqs {
			wg.Add(1)
			go func(i int, rq linkReq) {
				defer wg.Done()
				lr := linkResult{TTL: rq.TTL, IP: rq.IP, UptimeSec: -1}
				si, err := fetchSysinfo(rq.IP)
				if err != nil {
					out[i] = lr
					return
				}
				lr.OK = true
				lr.Node = si.Node
				if si.Sysinfo != nil {
					lr.UptimeSec = parseUptime(si.Sysinfo["uptime"])
					lr.UptimeStr = fieldStr(si.Sysinfo, "uptime")
					if l, ok := si.Sysinfo["loads"].([]interface{}); ok && len(l) > 0 {
						if f, ok := l[0].(float64); ok {
							lr.Load = strings.ReplaceAll(strconv.FormatFloat(f, 'f', 2, 64), ".", ",")
						}
					}
				}
				if si.MeshRF != nil {
					ch := fieldStr(si.MeshRF, "channel")
					if ch != "" {
						lr.Channel = ch
						if bw := fieldStr(si.MeshRF, "chanbw"); bw != "" {
							lr.Channel += " / " + bw + " MHz"
						}
					}
				}
				now := time.Now()
				add := func(dir, nip, nname string) map[string]interface{} {
					if nip == "" {
						return nil
					}
					v := findLink(si, nip, nname)
					base := []string{now.Format("2006-01-02"), now.Format("15:04:05"), strconv.Itoa(rq.TTL), si.Node, rq.IP, dir, nip}
					if v == nil {
						lr.Rows = append(lr.Rows, append(base, nname, "kein Link gefunden", "", "", "", ""))
						return nil
					}
					lr.Rows = append(lr.Rows, append(base, fieldStr(v, "hostname"), fieldStr(v, "linkType"),
						fieldStr(v, "signal"), fieldStr(v, "noise"), snrOf(v), otherFields(v)))
					s, ok1 := fieldNum(v, "signal")
					n, ok2 := fieldNum(v, "noise")
					if ok1 && ok2 && s != 0 && n != 0 {
						lr.Samples = append(lr.Samples, linkSample{Key: rq.IP + ">" + nip, Dir: dir, NeighborIP: nip,
							NeighborName: fieldStr(v, "hostname"), Signal: s, Noise: n, HasRF: true})
					}
					return v
				}
				add("zurück", rq.PrevIP, rq.PrevName)
				if v := add("vorwärts", rq.NextIP, rq.NextName); v != nil {
					lr.Text = linkText(v)
				} else if rq.NextIP != "" {
					lr.Text = "kein Link-Eintrag"
				}
				out[i] = lr
			}(i, rq)
		}
		wg.Wait()
		ch <- out
	}()
}

func (m *Monitor) checkBaseline(h *Hop, s linkSample) {
	b := m.base[s.Key]
	if b == nil {
		b = &baseline{}
		m.base[s.Key] = b
	}
	snr := s.Signal - s.Noise
	nb := s.NeighborName
	if nb == "" {
		nb = s.NeighborIP
	}
	if b.n >= 6 {
		if !b.noiseAlarm && s.Noise >= b.noise+noiseAlarmDB {
			b.noiseAlarm = true
			m.event(fmt.Sprintf("NOISE-ANSTIEG  %s (Empfang von %s): Noise %.0f dBm, normal %.0f dBm (+%.0f dB)", hopLabel(h), nb, s.Noise, b.noise, s.Noise-b.noise))
		} else if b.noiseAlarm && s.Noise <= b.noise+noiseAlarmDB/2 {
			b.noiseAlarm = false
			m.event(fmt.Sprintf("Noise wieder normal  %s (Empfang von %s): %.0f dBm", hopLabel(h), nb, s.Noise))
		}
		if !b.snrAlarm && snr <= b.snr-snrAlarmDB {
			b.snrAlarm = true
			m.event(fmt.Sprintf("SNR-EINBRUCH  %s (Empfang von %s): SNR %.0f dB, normal %.0f dB (Signal %.0f / Noise %.0f dBm)", hopLabel(h), nb, snr, b.snr, s.Signal, s.Noise))
		} else if b.snrAlarm && snr >= b.snr-snrAlarmDB/2 {
			b.snrAlarm = false
			m.event(fmt.Sprintf("SNR wieder normal  %s (Empfang von %s): %.0f dB", hopLabel(h), nb, snr))
		}
	}
	if !b.noiseAlarm && !b.snrAlarm {
		if b.n == 0 {
			b.noise, b.snr = s.Noise, snr
		} else {
			b.noise += 0.1 * (s.Noise - b.noise)
			b.snr += 0.1 * (snr - b.snr)
		}
		b.n++
	}
}

func (m *Monitor) handleLinks(res []linkResult) {
	now := time.Now()
	for _, lr := range res {
		var h *Hop
		for _, x := range m.hops {
			if x.TTL == lr.TTL && ipStr(x.IP) == lr.IP {
				h = x
			}
		}
		if h == nil {
			continue
		}
		if !lr.OK {
			if h.Link != "" && !strings.HasSuffix(h.Link, "(alt)") {
				h.Link += "  (alt)"
			}
			continue
		}
		if lr.UptimeSec >= 0 {
			if h.UptimeSec >= 0 && !h.UptimeAt.IsZero() {
				expected := h.UptimeSec + int64(now.Sub(h.UptimeAt).Seconds())
				if lr.UptimeSec+120 < expected {
					boot := now.Add(-time.Duration(lr.UptimeSec) * time.Second)
					h.Reboots++
					m.event(fmt.Sprintf("NEUSTART ERKANNT  %s – Uptime jetzt %s (vorher %s) → Knoten hat ca. um %s neu gestartet",
						hopLabel(h), lr.UptimeStr, h.Uptime, boot.Format("15:04:05")))
					h.CheckAfterOutage = false
				} else if h.CheckAfterOutage && !h.Down {
					m.event(fmt.Sprintf("KEIN NEUSTART  %s – Uptime läuft weiter (%s) → Knoten lief durch, nur die Verbindung war unterbrochen",
						hopLabel(h), lr.UptimeStr))
					h.CheckAfterOutage = false
				}
			}
			h.UptimeSec, h.Uptime, h.UptimeAt = lr.UptimeSec, lr.UptimeStr, now
		}
		if lr.Channel != "" {
			if h.Channel != "" && h.Channel != lr.Channel {
				m.event(fmt.Sprintf("KANALWECHSEL  %s: %s → %s", hopLabel(h), h.Channel, lr.Channel))
			}
			h.Channel = lr.Channel
		}
		h.Link = lr.Text
		for _, s := range lr.Samples {
			m.checkBaseline(h, s)
		}
		if m.linkFile != nil {
			for _, row := range lr.Rows {
				m.linkFile.WriteString(strings.Join(row, ";") + "\r\n")
			}
		}
		if m.nodeFile != nil {
			m.nodeFile.WriteString(strings.Join([]string{now.Format("2006-01-02"), now.Format("15:04:05"), strconv.Itoa(h.TTL),
				lr.Node, lr.IP, lr.UptimeStr, strconv.FormatInt(lr.UptimeSec, 10), lr.Channel, lr.Load}, ";") + "\r\n")
		}
	}
	m.publish()
}

// ---------------------------------------------------------------- Hauptschleife

func (m *Monitor) Run(ctx context.Context) {
	m.started = time.Now()
	m.event(fmt.Sprintf("START  Ziel (IP Ende): %s %s", m.dst, m.lookupName(m.dst)))
	if m.startIP != nil {
		m.event(fmt.Sprintf("       IP Start: %s %s", m.startIP, m.lookupName(m.startIP)))
		if si, err := fetchSysinfo(m.startIP.String()); err == nil && si.Node != "" {
			m.startName = normName(si.Node)
		} else {
			m.startName = normName(m.lookupName(m.startIP))
		}
	}
	m.event(fmt.Sprintf("       Ping-Intervall %s, AUSFALL nach %d Verlusten in Folge, Linkdaten: %v", m.cfg.Interval, m.cfg.Threshold, map[bool]string{true: "ja", false: "nein"}[m.cfg.LinkInfo]))
	m.event("       Log-Datei: " + m.EventPath)
	m.event("Traceroute wird ausgeführt …")
	tr := m.doTrace("Start")
	m.logTrace(tr)
	m.applyTrace(tr, true)
	m.publish()

	pingT := time.NewTicker(m.cfg.Interval)
	routeT := time.NewTicker(routeCheckEvery)
	linkT := time.NewTicker(linkCheckEvery)
	defer pingT.Stop()
	defer routeT.Stop()
	defer linkT.Stop()

	traceCh := make(chan traceResult, 1)
	linkCh := make(chan []linkResult, 1)
	tracing, linking := false, false
	var lastOutageTrace time.Time

	startTrace := func(reason string) {
		if tracing {
			return
		}
		tracing = true
		go func() { traceCh <- m.doTrace(reason) }()
	}
	startLinks := func() {
		if linking || !m.cfg.LinkInfo {
			return
		}
		linking = true
		m.startLinkFetch(linkCh)
	}
	startLinks()

	for {
		select {
		case <-ctx.Done():
			m.finish()
			return
		case <-pingT.C:
			changed, anyDown := m.pingRound()
			since := time.Since(lastOutageTrace)
			if anyDown && ((changed && since > 5*time.Second) || since > 15*time.Second) {
				lastOutageTrace = time.Now()
				startTrace("Unterbruch")
			}
		case <-routeT.C:
			startTrace("Routine")
		case tr := <-traceCh:
			tracing = false
			if ctx.Err() == nil {
				m.handleTrace(tr)
			}
		case <-linkT.C:
			startLinks()
		case lr := <-linkCh:
			linking = false
			m.handleLinks(lr)
		}
	}
}

func (m *Monitor) finish() {
	now := time.Now()
	var b strings.Builder
	fmt.Fprintf(&b, "STOP – Laufzeit %s, Zusammenfassung:", fmtDur(now.Sub(m.started)))
	for _, h := range m.hops {
		if h.IP == nil {
			fmt.Fprintf(&b, "\n      Hop %2d  *  (antwortet nicht)", h.TTL)
			continue
		}
		dt := h.DownTotal
		note := ""
		if h.Down {
			dt += now.Sub(h.DownSince)
			note = "  (Ausfall dauerte beim Stop noch an)"
		}
		loss := 0.0
		if h.Sent > 0 {
			loss = float64(h.Lost) * 100 / float64(h.Sent)
		}
		fmt.Fprintf(&b, "\n      Hop %2d  %-15s %-30s gesendet %d, verloren %d (%.1f %%), Ausfälle %d, Ausfallzeit %s, Neustarts %d%s",
			h.TTL, ipStr(h.IP), h.Name, h.Sent, h.Lost, loss, h.Outages, fmtDur(dt), h.Reboots, note)
	}
	m.event(b.String())
	m.publish()
	for _, f := range []*os.File{m.evFile, m.pingFile, m.linkFile, m.nodeFile} {
		if f != nil {
			f.Close()
		}
	}
	m.evFile = nil
}
