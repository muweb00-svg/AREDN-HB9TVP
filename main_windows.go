//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

const (
	appVersion = "2.0"
	appDate    = "November 2026"
	appTitle   = "AREDN Strecken-Monitor (Traceroute) V" + appVersion + " – HB9TVP"
)

const infoText = "AREDN Strecken-Monitor (Traceroute)\r\n" +
	"Version " + appVersion + "  –  " + appDate + "\r\n\r\n" +
	"Autor:  Urs, HB9TVP\r\n" +
	"Erstellt mit Unterstützung von Claude (Anthropic)\r\n\r\n" +
	"Zweck:\r\n" +
	"Überwachung einer AREDN-Strecke über mehrere Knoten (A bis K).\r\n" +
	"Erkennt Unterbrüche pro Abschnitt, Routenwechsel, Neustarts von Knoten,\r\n" +
	"Kanalwechsel sowie Noise-/SNR-Einbrüche und protokolliert alles\r\n" +
	"mit Datum und Zeit in Log- und CSV-Dateien.\r\n\r\n" +
	"Technik:\r\n" +
	"ICMP über die Windows-API (keine Admin-Rechte nötig),\r\n" +
	"Knotendaten über AREDN sysinfo.json (ohne Login).\r\n\r\n" +
	"Nutzung im Amateurfunk / AREDN-Mesh.\r\n" +
	"Benutzung auf eigene Verantwortung, ohne Gewähr.\r\n\r\n" +
	"73 de HB9TVP"

type hopModel struct {
	walk.TableModelBase
	rows []HopView
}

func (m *hopModel) RowCount() int { return len(m.rows) }

func (m *hopModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	r := m.rows[row]
	switch col {
	case 0:
		return r.Hop
	case 1:
		return r.IP
	case 2:
		return r.Name
	case 3:
		return r.Status
	case 4:
		return r.RTT
	case 5:
		return r.Loss
	case 6:
		return r.Outages
	case 7:
		return r.DownTotal
	case 8:
		return r.Uptime
	case 9:
		return r.Channel
	case 10:
		return r.Link
	}
	return ""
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
	if exe, err := os.Executable(); err == nil {
		d := filepath.Join(filepath.Dir(exe), "AREDN-Trace-Logs")
		if writableDir(d) {
			return d
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Documents", "AREDN-Trace-Logs")
}

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "-selftest" {
		selfTest(os.Args[2])
		return
	}

	var (
		mw                   *walk.MainWindow
		edStart, edEnd       *walk.LineEdit
		edLogDir             *walk.LineEdit
		neInterval, neThresh *walk.NumberEdit
		cbLinks              *walk.CheckBox
		btnStart, btnStop    *walk.PushButton
		btnDir               *walk.PushButton
		tv                   *walk.TableView
		teLog                *walk.TextEdit
		lblStatus            *walk.Label
		cancel               context.CancelFunc
		done                 chan struct{}
	)
	model := &hopModel{}
	logDir := defaultLogDir()

	// Optionale Startparameter, z.B. für eine Verknüpfung:
	//   AREDN-Trace.exe -start 10.1.2.3 -ende 10.4.5.6 -intervall 1 -auto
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
			logDir = next()
		case "-auto":
			argAuto = true
		}
	}

	setRunning := func(run bool) {
		btnStart.SetEnabled(!run)
		btnStop.SetEnabled(run)
		edStart.SetEnabled(!run)
		edEnd.SetEnabled(!run)
		neInterval.SetEnabled(!run)
		neThresh.SetEnabled(!run)
		cbLinks.SetEnabled(!run)
		btnDir.SetEnabled(!run)
	}

	onStart := func() {
		cfg := Config{
			Start:     strings.TrimSpace(edStart.Text()),
			End:       strings.TrimSpace(edEnd.Text()),
			Interval:  time.Duration(neInterval.Value()) * time.Second,
			Threshold: int(neThresh.Value()),
			LinkInfo:  cbLinks.Checked(),
			LogDir:    logDir,
		}
		if cfg.End == "" {
			walk.MsgBox(mw, "Eingabe fehlt", "Bitte «IP Ende» eingeben (Zielknoten K).", walk.MsgBoxIconWarning)
			return
		}
		onEvent := func(line string) {
			mw.Synchronize(func() { teLog.AppendText(line + "\r\n") })
		}
		onUpdate := func(rows []HopView, status string) {
			mw.Synchronize(func() {
				same := len(rows) == len(model.rows)
				model.rows = rows
				if same && len(rows) > 0 {
					model.PublishRowsChanged(0, len(rows)-1)
				} else {
					model.PublishRowsReset()
				}
				lblStatus.SetText(status)
			})
		}
		mon, err := NewMonitor(cfg, onEvent, onUpdate)
		if err != nil {
			walk.MsgBox(mw, "Fehler", err.Error(), walk.MsgBoxIconError)
			return
		}
		teLog.SetText("")
		model.rows = nil
		model.PublishRowsReset()
		lblStatus.SetText("Traceroute läuft …")
		setRunning(true)
		ctx, c := context.WithCancel(context.Background())
		cancel = c
		done = make(chan struct{})
		d := done
		go func() {
			mon.Run(ctx)
			close(d)
			mw.Synchronize(func() {
				setRunning(false)
				lblStatus.SetText("Gestoppt. Log: " + mon.EventPath)
			})
		}()
	}

	onStop := func() {
		if cancel != nil {
			cancel()
			cancel = nil
			btnStop.SetEnabled(false)
			lblStatus.SetText("Wird gestoppt …")
		}
	}

	err := MainWindow{
		AssignTo: &mw,
		Title:    appTitle,
		MinSize:  Size{Width: 900, Height: 550},
		Size:     Size{Width: 1250, Height: 760},
		Layout:   VBox{},
		Children: []Widget{
			GroupBox{
				Title:  "Strecke",
				Layout: Grid{Columns: 6},
				Children: []Widget{
					Label{Text: "IP Start (Knoten A, optional):"},
					LineEdit{AssignTo: &edStart, Text: argStart, MinSize: Size{Width: 170}, CueBanner: "leer = alle Hops (empfohlen)", ToolTipText: "Leer lassen = alle Hops ab diesem PC (empfohlen).\r\nDie IP dieses PCs NICHT eintragen – sie kommt im Pfad nie vor.\r\nNur eine IP aus der Spalte IP eintragen, um erst ab diesem Knoten zu überwachen."},
					Label{Text: "IP Ende (Knoten K):"},
					LineEdit{AssignTo: &edEnd, Text: argEnd, MinSize: Size{Width: 170}, ToolTipText: "IP-Adresse oder Name (z.B. hb9xyz-node.local.mesh)"},
					PushButton{AssignTo: &btnStart, Text: "Start", MinSize: Size{Width: 110}, OnClicked: onStart},
					PushButton{AssignTo: &btnStop, Text: "Stop", MinSize: Size{Width: 110}, Enabled: false, OnClicked: onStop},

					Label{Text: "Ping-Intervall (Sekunden):"},
					NumberEdit{AssignTo: &neInterval, Value: argInterval, MinValue: 1, MaxValue: 60, Decimals: 0},
					Label{Text: "AUSFALL nach x Verlusten:"},
					NumberEdit{AssignTo: &neThresh, Value: 3.0, MinValue: 1, MaxValue: 30, Decimals: 0},
					CheckBox{AssignTo: &cbLinks, Text: "AREDN-Knotendaten (SNR, Uptime, Kanal) mitloggen", Checked: true, ColumnSpan: 2},
				},
			},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					Label{Text: "Log-Ordner:"},
					LineEdit{AssignTo: &edLogDir, Text: logDir, ReadOnly: true},
					PushButton{AssignTo: &btnDir, Text: "Ändern …", OnClicked: func() {
						dlg := new(walk.FileDialog)
						dlg.Title = "Log-Ordner wählen"
						dlg.FilePath = logDir
						if ok, _ := dlg.ShowBrowseFolder(mw); ok && dlg.FilePath != "" {
							logDir = dlg.FilePath
							edLogDir.SetText(logDir)
						}
					}},
					PushButton{Text: "Ordner öffnen", OnClicked: func() {
						os.MkdirAll(logDir, 0o755)
						exec.Command("explorer", logDir).Start()
					}},
					PushButton{Text: "Info", OnClicked: func() {
						walk.MsgBox(mw, "Info / Impressum", infoText, walk.MsgBoxIconInformation)
					}},
				},
			},
			Label{AssignTo: &lblStatus, Text: "Bereit. IP Ende eingeben und Start drücken.", Font: Font{Bold: true}},
			VSplitter{
				Children: []Widget{
					TableView{
						AssignTo:         &tv,
						AlternatingRowBG: false,
						ColumnsOrderable: false,
						Columns: []TableViewColumn{
							{Title: "Hop", Width: 40},
							{Title: "IP", Width: 110},
							{Title: "Name", Width: 230},
							{Title: "Status", Width: 170},
							{Title: "RTT", Width: 60},
							{Title: "Verlust", Width: 130},
							{Title: "Ausfälle", Width: 60},
							{Title: "Ausfallzeit", Width: 80},
							{Title: "Uptime Knoten", Width: 130},
							{Title: "Kanal", Width: 80},
							{Title: "Link zum nächsten Hop", Width: 280},
						},
						Model: model,
						StyleCell: func(style *walk.CellStyle) {
							row := style.Row()
							if row < 0 || row >= len(model.rows) {
								return
							}
							switch model.rows[row].State {
							case stOK:
								style.BackgroundColor = walk.RGB(205, 245, 205)
							case stLoss:
								style.BackgroundColor = walk.RGB(255, 240, 170)
							case stDown:
								style.BackgroundColor = walk.RGB(255, 175, 175)
							case stNoReply:
								style.BackgroundColor = walk.RGB(225, 225, 225)
							}
						},
					},
					TextEdit{
						AssignTo: &teLog,
						ReadOnly: true,
						VScroll:  true,
						HScroll:  true,
						Font:     Font{Family: "Consolas", PointSize: 9},
					},
				},
			},
		},
	}.Create()
	if err != nil {
		walk.MsgBox(nil, "Fehler", fmt.Sprint(err), walk.MsgBoxIconError)
		return
	}
	_ = tv

	mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		if cancel != nil {
			cancel()
			select {
			case <-done:
			case <-time.After(4 * time.Second):
			}
		}
	})
	if argAuto && argEnd != "" {
		mw.Synchronize(onStart)
	}
	mw.Run()
}

// selfTest: aredntrace.exe -selftest <ip>  → schreibt selftest.txt (Diagnose ohne GUI)
func selfTest(target string) {
	var b strings.Builder
	defer func() {
		os.WriteFile("selftest.txt", []byte(b.String()), 0o644)
	}()
	ip, err := resolveIPv4(target)
	if err != nil {
		fmt.Fprintln(&b, "Fehler:", err)
		return
	}
	fmt.Fprintln(&b, "Ziel:", ip)
	for i := 0; i < 3; i++ {
		r, err := icmpEcho(ip, 128, time.Second)
		fmt.Fprintf(&b, "ping %d: from=%s status=%d rtt=%s err=%v\n", i, r.From, r.Status, r.RTT, err)
	}
	hops, reached := traceroute(ip)
	fmt.Fprintln(&b, "trace erreicht:", reached)
	for _, h := range hops {
		fmt.Fprintf(&b, "  %2d %s\n", h.TTL, ipStr(h.IP))
	}
}
