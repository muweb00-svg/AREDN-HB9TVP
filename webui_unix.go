//go:build !windows

package main

// Mac-/Linux-Version: Bedienung im Browser (nur lokal, 127.0.0.1).

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	appVersion = "2.0"
	appDate    = "November 2026"
)

//go:embed webui.html
var webPage string

type uiState struct {
	mu      sync.Mutex
	running bool
	status  string
	rows    []HopView
	lines   []string
	first   int // Index der ersten Zeile in lines (ältere wurden verworfen)
	cancel  context.CancelFunc
	done    chan struct{}
	logDir  string
	logPath string
}

func (s *uiState) addLine(l string) {
	s.mu.Lock()
	s.lines = append(s.lines, l)
	if len(s.lines) > 5000 {
		drop := len(s.lines) - 5000
		s.lines = s.lines[drop:]
		s.first += drop
	}
	s.mu.Unlock()
}

func writableDir(d string) bool {
	if os.MkdirAll(d, 0o755) != nil {
		return false
	}
	f, err := os.CreateTemp(d, "test*")
	if err != nil {
		return false
	}
	n := f.Name()
	f.Close()
	os.Remove(n)
	return true
}

func defaultLogDir() string {
	home, _ := os.UserHomeDir()
	// direkt im Benutzerordner (macOS fragt dann nicht nach Zugriff auf "Dokumente")
	d := filepath.Join(home, "AREDN-Trace-Logs")
	if writableDir(d) {
		return d
	}
	return filepath.Join(os.TempDir(), "AREDN-Trace-Logs")
}

func openURL(u string) {
	switch runtime.GOOS {
	case "darwin":
		exec.Command("open", u).Start()
	default:
		exec.Command("xdg-open", u).Start()
	}
}

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "-selftest" {
		selfTest(os.Args[2])
		return
	}
	// Mac-App: sich selbst losgelöst im Hintergrund starten und sofort beenden.
	// So kann macOS die App bei jedem Doppelklick neu "starten" – ein zweiter
	// Start öffnet dann einfach das Browserfenster der laufenden Instanz.
	if runtime.GOOS == "darwin" && os.Getenv("AREDNTRACE_CHILD") == "" {
		if exe, err := os.Executable(); err == nil && strings.Contains(exe, ".app/Contents/MacOS/") {
			cmd := exec.Command(exe, os.Args[1:]...)
			cmd.Env = append(os.Environ(), "AREDNTRACE_CHILD=1")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0); err == nil {
				cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
			}
			if cmd.Start() == nil {
				return
			}
		}
	}
	st := &uiState{logDir: defaultLogDir(), status: "Bereit. IP Ende eingeben und Start drücken."}
	noBrowser := false
	var argStart, argEnd string
	argInterval, argAuto := 1.0, false
	for i := 1; i < len(os.Args); i++ {
		a := strings.ToLower(os.Args[i])
		next := func() string {
			if i+1 < len(os.Args) {
				i++
				return os.Args[i]
			}
			return ""
		}
		switch a {
		case "-start":
			argStart = next()
		case "-ende", "-end":
			argEnd = next()
		case "-intervall", "-interval":
			fmt.Sscan(next(), &argInterval)
		case "-log":
			st.logDir = next()
		case "-auto":
			argAuto = true
		case "-nobrowser":
			noBrowser = true
		}
	}

	type startReq struct {
		Start, End string
		Interval   float64
		Threshold  int
		LinkInfo   bool
		LogDir     string
	}
	startMon := func(r startReq) error {
		st.mu.Lock()
		if st.running {
			st.mu.Unlock()
			return fmt.Errorf("läuft bereits")
		}
		st.mu.Unlock()
		if r.LogDir != "" {
			st.logDir = r.LogDir
		}
		if r.Interval < 1 {
			r.Interval = 1
		}
		cfg := Config{Start: strings.TrimSpace(r.Start), End: strings.TrimSpace(r.End),
			Interval: time.Duration(r.Interval * float64(time.Second)), Threshold: r.Threshold,
			LinkInfo: r.LinkInfo, LogDir: st.logDir}
		mon, err := NewMonitor(cfg, st.addLine, func(rows []HopView, status string) {
			st.mu.Lock()
			st.rows, st.status = rows, status
			st.mu.Unlock()
		})
		if err != nil {
			return err
		}
		ctx, cancel := context.WithCancel(context.Background())
		st.mu.Lock()
		st.running, st.cancel, st.done = true, cancel, make(chan struct{})
		st.lines, st.first, st.rows = nil, 0, nil
		st.status, st.logPath = "Traceroute läuft …", mon.EventPath
		done := st.done
		st.mu.Unlock()
		go func() {
			mon.Run(ctx)
			close(done)
			st.mu.Lock()
			st.running = false
			st.status = "Gestoppt. Log: " + mon.EventPath
			st.mu.Unlock()
		}()
		return nil
	}
	stopMon := func() {
		st.mu.Lock()
		c, d := st.cancel, st.done
		st.cancel = nil
		st.mu.Unlock()
		if c != nil {
			c()
			select {
			case <-d:
			case <-time.After(5 * time.Second):
			}
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page := strings.NewReplacer("{{VERSION}}", appVersion, "{{DATE}}", appDate).Replace(webPage)
		w.Write([]byte(page))
	})
	writeJSON := func(w http.ResponseWriter, v interface{}) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]interface{}{"logDir": st.logDir, "start": argStart, "end": argEnd,
			"interval": argInterval, "auto": argAuto})
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		var since int
		fmt.Sscan(r.URL.Query().Get("since"), &since)
		st.mu.Lock()
		defer st.mu.Unlock()
		idx := since - st.first
		if idx < 0 {
			idx = 0
		}
		var lines []string
		if idx < len(st.lines) {
			lines = append(lines, st.lines[idx:]...)
		}
		writeJSON(w, map[string]interface{}{"running": st.running, "status": st.status, "rows": st.rows,
			"lines": lines, "next": st.first + len(st.lines), "first": st.first, "logDir": st.logDir})
	})
	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		var req startReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := startMon(req); err != nil {
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]string{"ok": "1"})
	})
	mux.HandleFunc("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		stopMon()
		writeJSON(w, map[string]string{"ok": "1"})
	})
	mux.HandleFunc("/api/openlogs", func(w http.ResponseWriter, r *http.Request) {
		os.MkdirAll(st.logDir, 0o755)
		openURL(st.logDir)
		writeJSON(w, map[string]string{"ok": "1"})
	})
	mux.HandleFunc("/api/quit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"ok": "1"})
		go func() {
			stopMon()
			time.Sleep(300 * time.Millisecond)
			os.Exit(0)
		}()
	})

	// Fester Port, damit ein zweiter Start nur das Fenster wieder öffnet
	ln, err := net.Listen("tcp", "127.0.0.1:8765")
	if err != nil {
		// läuft schon -> Browser auf die laufende Instanz öffnen
		openURL("http://127.0.0.1:8765/")
		return
	}
	url := "http://127.0.0.1:8765/"
	fmt.Println("AREDN-Trace läuft. Bedienung im Browser:", url)
	if !noBrowser {
		go func() { time.Sleep(400 * time.Millisecond); openURL(url) }()
	}
	if argAuto && argEnd != "" {
		startMon(startReq{Start: argStart, End: argEnd, Interval: argInterval, Threshold: 3, LinkInfo: true})
	}
	http.Serve(ln, mux)
}

func selfTest(target string) {
	var b strings.Builder
	defer func() {
		fmt.Print(b.String())
		os.WriteFile("selftest.txt", []byte(b.String()), 0o644)
	}()
	ip, err := resolveIPv4(target)
	if err != nil {
		fmt.Fprintln(&b, "Fehler:", err)
		return
	}
	fmt.Fprintln(&b, "Ziel:", ip)
	for i := 0; i < 3; i++ {
		r, err := icmpEcho(ip, 64, time.Second)
		fmt.Fprintf(&b, "ping %d: from=%s status=%d rtt=%s err=%v\n", i, r.From, r.Status, r.RTT, err)
	}
	hops, reached := traceroute(ip)
	fmt.Fprintln(&b, "trace erreicht:", reached)
	for _, h := range hops {
		fmt.Fprintf(&b, "  %2d %s %s\n", h.TTL, ipStr(h.IP), h.Note)
	}
}
