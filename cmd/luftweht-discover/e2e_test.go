package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/discover"
)

// The test binary doubles as nmap: it reads targets from stdin and writes XML,
// and it never opens a socket.
const (
	fakeEnv = "LUFTWEHT_TEST_FAKE_NMAP"
	logEnv  = "LUFTWEHT_TEST_NMAP_LOG"
	liveOne = "127.0.0.2"
)

func TestMain(m *testing.M) {
	if os.Getenv(fakeEnv) == "1" {
		if err := fakeNmap(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fakeNmap(args []string) error {
	log, err := os.OpenFile(os.Getenv(logEnv), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	fmt.Fprintln(log, strings.Join(args, " "))
	log.Close()

	var out, spec string
	for i, a := range args {
		switch a {
		case "-oX":
			out = args[i+1]
		case "-p":
			spec = args[i+1]
		}
	}
	var targets []string
	for s := bufio.NewScanner(os.Stdin); s.Scan(); {
		targets = append(targets, s.Text())
	}
	ports := map[string][]int{}
	proto := "tcp"
	if !slices.Contains(args, "-sS") {
		proto = "udp"
	}
	for _, item := range strings.Split(spec, ",") {
		if item == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(item, "T:"); ok {
			item, proto = rest, "tcp"
		}
		if rest, ok := strings.CutPrefix(item, "U:"); ok {
			item, proto = rest, "udp"
		}
		first, last, found := strings.Cut(item, "-")
		if !found {
			last = first
		}
		lo, err := strconv.Atoi(first)
		if err != nil {
			return err
		}
		hi, err := strconv.Atoi(last)
		if err != nil {
			return err
		}
		for p := lo; p <= hi; p++ {
			ports[proto] = append(ports[proto], p)
		}
	}

	var x strings.Builder
	x.WriteString(`<?xml version="1.0"?><nmaprun scanner="nmap">`)
	for _, p := range []string{"tcp", "udp"} {
		if len(ports[p]) > 0 {
			fmt.Fprintf(&x, `<scaninfo type="syn" protocol="%s" numservices="%d"/>`, p, len(ports[p]))
		}
	}
	for _, t := range targets {
		state, reason := "up", "user-set"
		if slices.Contains(args, "-sn") {
			state, reason = "down", "no-response"
			if t == liveOne {
				state, reason = "up", "echo-reply"
			}
		}
		fmt.Fprintf(&x, `<host><status state="%s" reason="%s" reason_ttl="64"/><address addr="%s" addrtype="ipv4"/><ports>`, state, reason, t)
		for _, p := range []string{"tcp", "udp"} {
			for _, n := range ports[p] {
				st, why := "filtered", "no-response"
				switch {
				case p == "udp":
					st = "open|filtered"
				case t == liveOne && (n == 80 || n == 445):
					st, why = "open", "syn-ack"
					fmt.Printf("Discovered open port %d/%s on %s\n", n, p, t)
				case t == liveOne:
					st, why = "closed", "reset"
				}
				fmt.Fprintf(&x, `<port protocol="%s" portid="%d"><state state="%s" reason="%s" reason_ttl="64"/></port>`, p, n, st, why)
			}
		}
		x.WriteString(`</ports></host>`)
	}
	x.WriteString(`<runstats><finished exit="success"/></runstats></nmaprun>`)
	return os.WriteFile(out, []byte(x.String()), 0o600)
}

// testApp is the command with every way out to the network replaced.
func testApp(out io.Writer, env map[string]string) *app {
	return &app{
		in: strings.NewReader(""), out: out, errOut: out,
		getenv:   func(k string) string { return env[k] },
		unsetenv: func(k string) { delete(env, k) },
		euid:     func() int { return 1000 },
		system: func(nmapBin string) discover.System {
			s := discover.DefaultSystem(nmapBin)
			s.Probe = func(context.Context, netip.AddrPort) error { return nil }
			s.Links = func() ([]discover.Link, []netip.Addr, error) { return nil, nil, nil }
			s.Neighbors = func(context.Context) ([]core.Evidence, error) { return nil, nil }
			s.Listen = func(ctx context.Context, _ string, _ func(core.Evidence)) error { <-ctx.Done(); return nil }
			s.Resolver = func() (netip.Addr, string, error) { return netip.Addr{}, "", errors.New("none") }
			s.NXC = func() (string, bool) { return "", false }
			return s
		},
	}
}

// setUpFake points the command at the fake nmap and returns its log.
func setUpFake(t *testing.T) (log string) {
	t.Helper()
	dir := t.TempDir()
	var services strings.Builder
	for i := 1; i <= 1100; i++ {
		fmt.Fprintf(&services, "s %d/tcp %f\n", i, 1/float64(i+1))
	}
	for i := 1; i <= 200; i++ {
		fmt.Fprintf(&services, "s %d/udp %f\n", i, 1/float64(i+1))
	}
	if err := os.WriteFile(filepath.Join(dir, "nmap-services"), []byte(services.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	log = filepath.Join(dir, "nmap.log")
	t.Setenv("NMAPDIR", dir)
	t.Setenv(fakeEnv, "1")
	t.Setenv(logEnv, log)
	return log
}

func invocations(t *testing.T, log string) []string {
	t.Helper()
	data, err := os.ReadFile(log)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func run(t *testing.T, env map[string]string, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	safe := &lockedWriter{w: &out}
	err := testApp(safe, env).command().run(context.Background(), args)
	safe.mu.Lock()
	defer safe.mu.Unlock()
	return out.String(), err
}

func TestScanServeAndResume(t *testing.T) {
	log := setUpFake(t)
	db := filepath.Join(t.TempDir(), "client.db")
	scan := []string{"scan", "-d", db, "--nmap", os.Args[0], "--allow-unprivileged", "--no-passive", "--no-nxc",
		"--vpn", "--no-udp", "127.0.0.0/29"}
	out, err := run(t, nil, scan...)
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, out)
	}
	first := invocations(t, log)
	if len(first) == 0 {
		t.Fatal("no nmap run")
	}
	for _, line := range first {
		for _, banned := range []string{"-sU", "-PU", "-T4", "-T5", "--min-rate", "--host-timeout"} {
			if strings.Contains(line, banned) {
				t.Errorf("%s in: %s", banned, line)
			}
		}
		if !strings.Contains(line, "--max-rate") {
			t.Errorf("no ceiling: %s", line)
		}
	}
	if info, err := os.Stat(db); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("database mode: %v, %v", info.Mode(), err)
	}

	const password = "correct horse battery"
	env := map[string]string{"LUFTWEHT_PASSWORD": password}
	if out, err := run(t, env, "user", "add", "-d", db, "sam", "--role", "admin"); err != nil {
		t.Fatalf("user add: %v\n%s", err, out)
	}
	if _, kept := env["LUFTWEHT_PASSWORD"]; kept {
		t.Error("the password stayed in the environment")
	}

	// serve, then read the hosts as a teammate would.
	reader, writer := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		err := testApp(writer, nil).command().run(ctx, []string{"serve", "-d", db, "--listen", "127.0.0.1:0"})
		writer.CloseWithError(err)
		served <- err
	}()
	url, fingerprint := "", ""
	lines := bufio.NewScanner(reader)
	for (url == "" || fingerprint == "") && lines.Scan() {
		if _, after, ok := strings.Cut(lines.Text(), "dashboard: "); ok {
			url = after
		}
		if _, after, ok := strings.Cut(lines.Text(), "fingerprint: "); ok {
			fingerprint = after
		}
	}
	go io.Copy(io.Discard, reader)
	if !strings.HasPrefix(url, "https://127.0.0.1:") || len(fingerprint) != 95 {
		t.Fatalf("url %q, fingerprint %q: %v", url, fingerprint, lines.Err())
	}
	cert, err := os.ReadFile(db + ".crt")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cert)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 20 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	get := func(path string, into any) int {
		t.Helper()
		resp, err := client.Get(url + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if into != nil && resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode
	}
	if code := get("/api/hosts", nil); code != http.StatusUnauthorized {
		t.Errorf("without a session: %d", code)
	}
	resp, err := client.Post(url+"/api/login", "application/json",
		strings.NewReader(`{"name":"sam","password":"`+password+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %s", resp.Status)
	}
	var hosts struct {
		Hosts []core.Host
		Total int
	}
	if code := get("/api/hosts", &hosts); code != http.StatusOK || hosts.Total != 1 {
		t.Fatalf("hosts: %d %+v", code, hosts)
	}
	h := hosts.Hosts[0]
	if h.Addr.String() != liveOne || h.Label != core.LabelConfirmed || !slices.Equal(h.OpenPorts, []string{"80/tcp", "445/tcp"}) {
		t.Errorf("host %+v", h)
	}
	var sum core.Summary
	get("/api/summary", &sum)
	if sum.Engagement != "client" || sum.InScope != 8 {
		t.Errorf("summary %+v", sum)
	}
	var nets []core.SubnetSummary
	get("/api/subnets", &nets)
	if len(nets) != 1 || nets[0].Covered != 8 {
		t.Errorf("subnets %+v", nets)
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Error("serve did not stop")
	}

	if out, err := run(t, nil, scan...); err != nil {
		t.Fatalf("second scan: %v\n%s", err, out)
	}
	if again := invocations(t, log); len(again) != len(first) {
		t.Errorf("the second scan ran nmap %d more times: %v", len(again)-len(first), again[len(first):])
	}
}

func TestPlanTouchesNothing(t *testing.T) {
	log := setUpFake(t)
	db := filepath.Join(t.TempDir(), "d.db")
	out, err := run(t, nil, "scan", "-d", db, "--nmap", os.Args[0], "--plan", "--vpn", "--no-udp", "--no-passive",
		"--no-nxc", "--ad-user", "reader", "--ad-insecure", "127.0.0.0/29")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "nmap -sn") || !strings.Contains(out, "-Pn") {
		t.Errorf("plan:\n%s", out)
	}
	if _, err := os.Stat(db); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("--plan created the database: %v", err)
	}
	if got := invocations(t, log); got != nil {
		t.Errorf("--plan ran nmap: %v", got)
	}
}

func TestRefusals(t *testing.T) {
	log := setUpFake(t)
	dir := t.TempDir()
	db := filepath.Join(dir, "d.db")
	nmap := []string{"--nmap", os.Args[0], "--no-passive", "--no-nxc"}
	scan := func(args ...string) []string { return append(append([]string{"scan", "-d", db}, nmap...), args...) }
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no root":       {scan("127.0.0.1"), "root"},
		"typo":          {scan("--allow-unprivileged", "127.0.0.5/24"), "host bits"},
		"oversized":     {scan("--allow-unprivileged", "10.0.0.0/8"), "more than"},
		"no target":     {scan("--allow-unprivileged"), "target"},
		"no database":   {[]string{"scan", "127.0.0.1"}, "database"},
		"serve missing": {[]string{"serve", "-d", filepath.Join(dir, "absent.db")}, "user add"},
		"bad role":      {[]string{"user", "add", "-d", db, "sam", "--role", "root"}, "role"},
	} {
		if _, err := run(t, nil, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.Stat(db); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused command created the database: %v", err)
	}
	if got := invocations(t, log); got != nil {
		t.Errorf("a refused command ran nmap: %v", got)
	}

	env := map[string]string{"LUFTWEHT_PASSWORD": "short"}
	if _, err := run(t, env, "user", "add", "-d", db, "sam"); err == nil {
		t.Error("short password accepted")
	}
	if _, err := run(t, nil, "serve", "-d", db); err == nil || !strings.Contains(err.Error(), "user add") {
		t.Errorf("serve with no users: %v", err)
	}
	env = map[string]string{"LUFTWEHT_PASSWORD": "a long enough password"}
	if out, err := run(t, env, "user", "add", "-d", db, "sam"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, listen := range []string{"0.0.0.0:0", ":0", "[::]:0"} {
		if _, err := run(t, nil, "serve", "-d", db, "--listen", listen); err == nil || !strings.Contains(err.Error(), "--listen-any") {
			t.Errorf("serve %s: %v", listen, err)
		}
	}
}
