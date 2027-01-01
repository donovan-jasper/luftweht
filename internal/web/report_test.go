package web

import (
	"bytes"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const xss = `<script>alert(1)</script>"'`

func reportStore() *fakeStore {
	f := newFake()
	web := answered("10.0.0.1", "web.example.test", xss)
	web.OpenPorts = []string{"80/tcp", "445/tcp"}
	web.ProvisionalPorts = []string{"445/tcp"}
	f.add(web, nil, []core.Port{
		{Addr: web.Addr, Proto: "tcp", Number: 80, State: core.StateOpen, Service: "http", Product: "nginx " + xss, Version: "1.2\u202e"},
		{Addr: web.Addr, Proto: "tcp", Number: 22, State: core.StateClosed, Service: "ssh-closed"},
		{Addr: web.Addr, Proto: "tcp", Number: 445, State: core.StateOpen, Service: "microsoft-ds", Provisional: true},
	})
	f.add(answered("10.0.1.7", "other.example.test"), nil, nil)
	f.add(host("10.0.0.9", core.LabelRecordedSilent, "ghost.example.test"), nil, nil)
	f.add(host("10.0.0.10", core.LabelLikelyFalse, "manufactured.example.test"), nil, nil)
	out := host("10.0.2.1", core.LabelUnconfirmed, "outside.example.test")
	out.OutOfScope = true
	f.add(out, nil, nil)
	f.subnets = []core.SubnetSummary{
		{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Total: 256, Covered: 200, Unverified: 40},
		{Prefix: netip.MustParsePrefix("10.0.1.0/24"), Total: 256, Covered: 256},
	}
	f.summary = core.Summary{Engagement: "acme " + xss, InScope: 512,
		Steps: []core.StepProgress{{ID: "ports:full", Title: "All ports " + xss, Status: "running"}}}
	return f
}

func TestReport(t *testing.T) {
	var b bytes.Buffer
	if err := Export(reportStore(), "report", &b); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{
		"<!doctype html>", "<style>", "10.0.0.0/24", "10.0.1.0/24", "web.example.test", "other.example.test",
		"ghost.example.test", "80/tcp", "nginx", "1.2", "445/tcp", "microsoft-ds", "(provisional)",
		"All ports", "Recorded but silent", "&lt;script&gt;",
		// 56 addresses of the first subnet are covered by neither count.
		`<td class="num">40</td><td class="num">16</td>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	for _, banned := range []string{"<script", "\u202e", "ssh-closed", "manufactured.example.test", "outside.example.test",
		"http://", "https://", "<link", "src="} {
		if strings.Contains(page, banned) {
			t.Errorf("report contains %q", banned)
		}
	}
}

func TestExportUnknownFormat(t *testing.T) {
	if err := Export(newFake(), "xml", &bytes.Buffer{}); err == nil {
		t.Error("xml accepted")
	}
}

func TestExportReportsStoreErrors(t *testing.T) {
	f := reportStore()
	f.fail = errors.New("disk gone")
	for _, format := range []string{"hosts", "hosts-command", "report", "csv", "json"} {
		if err := Export(f, format, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: no error", format)
		}
	}
}

var newExportRoutes = map[string]struct{ contentType, disposition, holds, kind string }{
	"/api/export.hosts":         {"text/plain", `attachment; filename="acme-hosts.txt"`, "10.0.0.1 web.example.test web", "hosts"},
	"/api/export.hosts-command": {"text/plain", "", "sudo sh <<'LUFTWEHT_HOSTS'", "hosts-command"},
	"/api/export.report":        {"text/html", `attachment; filename="acme-report.html"`, "web.example.test", "report"},
}

func TestNewExportRoutes(t *testing.T) {
	e := newEnv(t)
	from := reportStore()
	e.store.hosts, e.store.details, e.store.subnets = from.hosts, from.details, from.subnets
	e.store.maxLimit = 1
	for path := range newExportRoutes {
		for _, cookie := range []*http.Cookie{nil, {Name: cookieName, Value: "forged"}} {
			if w := e.do(req{method: "GET", path: path, cookie: cookie}); w.Code != 401 || strings.Contains(w.Body.String(), "example.test") {
				t.Errorf("%s without a session: %d %s", path, w.Code, w.Body)
			}
		}
	}
	c := e.login("bob")
	for path, want := range newExportRoutes {
		w := c.get(path)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), want.contentType) ||
			w.Header().Get("Content-Disposition") != want.disposition || !strings.Contains(w.Body.String(), want.holds) {
			t.Errorf("%s: %d %v\n%s", path, w.Code, w.Header(), w.Body)
		}
		if !e.store.audited("bob: export " + want.kind) {
			t.Errorf("%s not audited", path)
		}
		// A filtered export holds only what matches.
		filtered := c.get(path + "?subnet=10.0.1.0/24").Body.String()
		if strings.Contains(filtered, "web.example.test") || !strings.Contains(filtered, "other.example.test") {
			t.Errorf("%s filtered:\n%s", path, filtered)
		}
	}
	e.store.auditFail = errors.New("read only")
	for path := range newExportRoutes {
		if w := c.get(path); w.Code != 500 || strings.Contains(w.Body.String(), "example.test") {
			t.Errorf("%s unaudited: %d %s", path, w.Code, w.Body)
		}
	}
}
