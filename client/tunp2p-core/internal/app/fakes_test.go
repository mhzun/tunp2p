package app

import (
	"context"
	"encoding/json"
	"strings"
	"sync"

	"tunp2p/core/internal/share"
	"tunp2p/core/internal/tun"
	"tunp2p/core/internal/winexec"
)

// The fakes in this file are the machine's whole surface for the suite: a
// scripted SMB stack, a counting DNS flusher and a virtual adapter that only
// records what it was asked for. Nothing here runs PowerShell, touches the hosts
// file or needs elevation.

// fakeSMB answers the scripts in internal/share by keeping the small amount of
// state Windows would hold: which folders are published, which drives are mapped
// and which files a peer has open.
//
// Dispatch is by the cmdlet each script calls rather than by the script text,
// because the create script also contains a remove and a query; the order of the
// checks below is what makes that unambiguous.
type fakeSMB struct {
	mu        sync.Mutex
	shares    map[string]string
	mappings  map[string]string
	openFiles []smbOpenRow
	service   string
	startType string
	rule      bool
	busy      map[string]bool
	// failOn makes the script containing this marker answer the way a terminated
	// PowerShell error record does, which is how a test simulates a rejected ACL
	// or a share that Windows refuses to create.
	failOn string

	published []winexec.Env
	scripts   []string
	netshes   [][]string
}

type smbOpenRow struct {
	ShareName      string `json:"ShareName"`
	Path           string `json:"Path"`
	ClientUserName string `json:"ClientUserName"`
	SessionId      int    `json:"SessionId"`
}

func newFakeSMB() *fakeSMB {
	return &fakeSMB{
		shares:    map[string]string{},
		mappings:  map[string]string{},
		busy:      map[string]bool{},
		service:   "Running",
		startType: "Automatic",
	}
}

func (f *fakeSMB) PowerShell(_ context.Context, script string, env winexec.Env) (winexec.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scripts = append(f.scripts, script)
	if f.failOn != "" && strings.Contains(script, f.failOn) {
		return winexec.Result{
			Stderr: "拒绝访问。 [CategoryInfo : NotSpecified] [FullyQualifiedErrorId : 5,Microsoft.Windows.SMB.PowerShell.Cmdlets]",
			Code:   1,
		}, nil
	}
	switch {
	case strings.Contains(script, "New-SmbShare"):
		name, path := env["SHARE_NAME"], env["SHARE_PATH"]
		if name == "" || path == "" {
			return winexec.Result{}, nil
		}
		f.shares[name] = path
		f.published = append(f.published, env)
		return f.json(map[string]string{"Name": name, "Path": path})
	case strings.Contains(script, "Get-SmbOpenFile"):
		rows := make([]smbOpenRow, len(f.openFiles))
		copy(rows, f.openFiles)
		if len(rows) == 0 {
			return winexec.Result{}, nil
		}
		return f.json(rows)
	case strings.Contains(script, "Get-SmbMapping"):
		return f.json(f.mappingRows())
	case strings.Contains(script, "Get-SmbShare"):
		return f.json(f.shareRows())
	case strings.Contains(script, "Remove-SmbShare"):
		delete(f.shares, env["SHARE_NAME"])
		return winexec.Result{}, nil
	case strings.Contains(script, "New-SmbMapping"):
		unc := `\` + `\` + env["REMOTE_HOST"] + `\` + env["REMOTE_SHARE"]
		f.mappings[env["LOCAL_PATH"]] = unc
		return f.json(map[string]string{
			"LocalPath": env["LOCAL_PATH"], "RemotePath": unc, "Status": "OK",
		})
	case strings.Contains(script, "Remove-SmbMapping"):
		delete(f.mappings, env["LOCAL_PATH"])
		return winexec.Result{}, nil
	case strings.Contains(script, "Test-Path -LiteralPath"):
		if f.busy[strings.TrimSuffix(env["DRIVE"], ":")] {
			return winexec.Result{Stdout: "busy"}, nil
		}
		return winexec.Result{Stdout: "free"}, nil
	case strings.Contains(script, "Get-Service -Name LanmanServer"):
		return f.json(map[string]string{"status": f.service, "startType": f.startType})
	case strings.Contains(script, "Get-NetFirewallRule"):
		if !f.rule {
			return f.json(map[string]any{"present": false})
		}
		return f.json(map[string]any{
			"present": true, "enabled": true, "profile": "Any", "localPort": "445",
			"interfaces": []string{"TunP2P"},
		})
	default:
		// The guest-logon switch and anything a future script adds: the cmdlets
		// succeed and print nothing.
		return winexec.Result{}, nil
	}
}

func (f *fakeSMB) Netsh(_ context.Context, args ...string) (winexec.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netshes = append(f.netshes, args)
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "add rule"):
		f.rule = true
	case strings.Contains(joined, "delete rule"):
		f.rule = false
	}
	return winexec.Result{}, nil
}

func (f *fakeSMB) shareRows() []map[string]string {
	rows := make([]map[string]string, 0, len(f.shares))
	for name, path := range f.shares {
		if !strings.HasPrefix(name, share.NamePrefix) {
			continue
		}
		rows = append(rows, map[string]string{"Name": name, "Path": path})
	}
	return rows
}

func (f *fakeSMB) mappingRows() []map[string]string {
	rows := make([]map[string]string, 0, len(f.mappings))
	for local, unc := range f.mappings {
		rows = append(rows, map[string]string{"LocalPath": local, "RemotePath": unc, "Status": "OK"})
	}
	return rows
}

func (f *fakeSMB) json(value any) (winexec.Result, error) {
	blob, err := json.Marshal(value)
	if err != nil {
		return winexec.Result{}, err
	}
	return winexec.Result{Stdout: string(blob)}, nil
}

// setOpenFiles is how a test claims somebody is reading our folders right now.
func (f *fakeSMB) setOpenFiles(rows ...smbOpenRow) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openFiles = append([]smbOpenRow(nil), rows...)
}

// injectShare adds a published folder without going through Create, which is how
// a test shows what the user did by hand in the Share tab.
func (f *fakeSMB) injectShare(name, path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.shares[name] = path
}

// injectMapping adds a mapped drive, which the engine cannot create unless a peer
// has announced a folder.
func (f *fakeSMB) injectMapping(drive, host, smbName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mappings[drive+":"] = `\` + `\` + host + `\` + smbName
}

// netshCalls copies the firewall argument vectors recorded so far.
func (f *fakeSMB) netshCalls() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.netshes))
	for i, args := range f.netshes {
		out[i] = append([]string(nil), args...)
	}
	return out
}

// scriptCount counts the scripts carrying a marker, which is how a test says "the
// core did not run that PowerShell".
func (f *fakeSMB) scriptCount(marker string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int
	for _, script := range f.scripts {
		if strings.Contains(script, marker) {
			n++
		}
	}
	return n
}

// fakeDNS counts the flushes instead of running ipconfig.
type fakeDNS struct {
	mu      sync.Mutex
	flushes int
}

func (f *fakeDNS) FlushDNS(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushes++
	return nil
}

func (f *fakeDNS) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.flushes
}

// tunStub is the adapter seam: it hands back a device that goes nowhere and keeps
// the options it was asked to use, which is what an MTU or address assertion
// needs.
type tunStub struct {
	mu   sync.Mutex
	opts []tun.Options
	note string
}

func (s *tunStub) open(_ context.Context, opt tun.Options) (tun.Device, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts = append(s.opts, opt)
	return tun.NewNull(opt.Name), s.note, nil
}

func (s *tunStub) calls() []tun.Options {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]tun.Options(nil), s.opts...)
}
