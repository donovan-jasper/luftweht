package orchestrator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/config"
	"github.com/donovan-jasper/luftweht/internal/db"
	"github.com/donovan-jasper/luftweht/internal/models"
)

func TestExpandSubnetRespectsTarget(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   []string
	}{
		{"192.0.2.8/30", []string{"192.0.2.9", "192.0.2.10"}},
		{"192.0.2.10/31", []string{"192.0.2.10", "192.0.2.11"}},
		{"192.0.2.10/32", []string{"192.0.2.10"}},
		{"192.0.2.10", []string{"192.0.2.10"}},
	} {
		t.Run(tc.target, func(t *testing.T) {
			var got []string
			if err := walkTargetIPs(context.Background(), tc.target, func(ip string) error { got = append(got, ip); return nil }); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expanded %s to %d addresses; want %v (got first: %v)", tc.target, len(got), tc.want, got[:min(len(got), 4)])
			}
		})
	}
}

func TestSplitSubnetMasksNetwork(t *testing.T) {
	want := []string{"192.0.2.0/24", "192.0.3.0/24"}
	if got := splitSubnet("192.0.3.17/23"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v; want %v", got, want)
	}
}

func TestDirectTargetsPreserveLargeSubnetAndDeduplicate(t *testing.T) {
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	o := NewOrchestrator(database, config.DefaultConfig())
	defer o.Stop()
	o.queueAllIPs([]string{"192.0.2.0/23", "192.0.2.1/32"})
	close(o.tcpQueue)
	queued := 0
	for range o.tcpQueue {
		queued++
	}
	if queued != 510 {
		t.Fatalf("queued %d addresses; want 510 unique targets", queued)
	}
	for _, ip := range []string{"192.0.2.255", "192.0.3.0"} {
		if _, err := database.GetHostByIP(ip); err != nil {
			t.Errorf("missing interior address %s: %v", ip, err)
		}
	}
}

func TestCancelledDirectExpansionDoesNotInsertHosts(t *testing.T) {
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	o := NewOrchestrator(database, config.DefaultConfig())
	o.Stop()
	o.queueAllIPs([]string{"192.0.0.0/20"})
	var count int
	if err := database.QueryRow("SELECT COUNT(*) FROM hosts").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("inserted %d hosts after cancellation", count)
	}
}

func TestCancelledPipelineStopsWithoutCompleting(t *testing.T) {
	installFakeNmap(t)
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.SkipDiscovery = true
	cfg.MaxWorkers = 2
	o := NewOrchestrator(database, cfg)
	done := make(chan error, 1)
	go func() { done <- o.Run([]string{"192.0.2.0/30"}) }()
	deadline := time.After(3 * time.Second)
	for {
		var count int
		if err := database.QueryRow("SELECT COUNT(*) FROM scan_progress").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count > 0 {
			break
		}
		select {
		case <-deadline:
			o.Stop()
			t.Fatal("pipeline never reached chunks")
		case <-time.After(time.Millisecond):
		}
	}
	o.Stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v; want context cancellation", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled pipeline failed to stop")
	}
}

func TestPipelineDrainsWithBackpressure(t *testing.T) {
	installFakeNmap(t)
	t.Setenv("LUFTWEHT_TEST_CHUNK_DELAY", "0.1")
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.MaxWorkers = 1
	cfg.SkipService, cfg.SkipUDP = true, true
	o := NewOrchestrator(database, cfg)
	o.fullTCPQueue = make(chan models.ChunkJob, 1)
	done := make(chan error, 1)
	go func() { done <- o.Run([]string{"192.0.2.0/30"}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		o.Stop()
		<-done
		t.Fatal("workers deadlocked while queueing follow-up chunks")
	}
}

func TestFailedChunksAreReportedAndCanBeRetried(t *testing.T) {
	installFakeNmap(t)
	t.Setenv("LUFTWEHT_TEST_FAIL_CHUNKS", "yes")
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.SkipDiscovery, cfg.SkipService, cfg.SkipUDP = true, true, true
	cfg.MaxWorkers = 2
	o := NewOrchestrator(database, cfg)
	if err := o.Run([]string{"192.0.2.1"}); err == nil {
		t.Error("failed scans reported success")
	}
	o.Stop()
	host, err := database.GetHostByIP("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if host.Status == models.HostStatusComplete {
		t.Error("failed host marked complete")
	}
	hasIncomplete, _, err := database.HasIncompleteScans()
	if err != nil {
		t.Fatal(err)
	}
	if !hasIncomplete {
		t.Error("failed chunks not offered for resume")
	}
	t.Setenv("LUFTWEHT_TEST_FAIL_CHUNKS", "")
	o = NewOrchestrator(database, cfg)
	defer o.Stop()
	if err := o.Run([]string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	host, err = database.GetHostByIP("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if host.Status != models.HostStatusComplete {
		t.Fatalf("retry ended in %s", host.Status)
	}
}

func TestFullScanPortsReceiveServiceDetection(t *testing.T) {
	installFakeNmap(t)
	for _, noFastPorts := range []string{"", "yes"} {
		t.Run("no_fast_ports="+noFastPorts, func(t *testing.T) {
			t.Setenv("LUFTWEHT_TEST_NO_FAST_PORTS", noFastPorts)
			database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if err := database.Migrate(); err != nil {
				t.Fatal(err)
			}
			cfg := config.DefaultConfig()
			cfg.SkipDiscovery, cfg.SkipUDP = true, true
			cfg.MaxWorkers = 2
			o := NewOrchestrator(database, cfg)
			defer o.Stop()
			if err := o.Run([]string{"192.0.2.1"}); err != nil {
				t.Fatal(err)
			}
			host, err := database.GetHostByIP("192.0.2.1")
			if err != nil {
				t.Fatal(err)
			}
			ports, err := database.GetOpenPorts(host.ID, "tcp")
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, p := range ports {
				if p.Port == 8080 && p.Version == "Fixture 1.0" {
					found = true
				}
			}
			if !found {
				t.Fatalf("full TCP port never received version detection: %+v", ports)
			}
		})
	}
}

func TestDiscoveryKeepsPartialHostsAndReportsFailure(t *testing.T) {
	installFakeNmap(t)
	t.Setenv("LUFTWEHT_TEST_FAIL_DISCOVERY", "yes")
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.MaxWorkers = 2
	cfg.SkipService, cfg.SkipUDP = true, true
	o := NewOrchestrator(database, cfg)
	defer o.Stop()
	if err := o.Run([]string{"192.0.2.0/30"}); err == nil {
		t.Error("discovery failure was not reported")
	}
	hosts, err := database.GetAllHosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("lost partial discovery results: got %d hosts", len(hosts))
	}
}

func TestResumeSkipsCompletedChunksBetweenFailures(t *testing.T) {
	installFakeNmap(t)
	for _, phase := range []models.ScanType{models.ScanTypeFullTCP, models.ScanTypeFullUDP} {
		t.Run(string(phase), func(t *testing.T) {
			database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if err := database.Migrate(); err != nil {
				t.Fatal(err)
			}
			host, err := database.InsertHost("192.0.2.1", "", "192.0.2.1/32")
			if err != nil {
				t.Fatal(err)
			}
			ids, err := database.CreateChunkJobs(host.ID, phase, models.DefaultTCPChunks())
			if err != nil {
				t.Fatal(err)
			}
			for i, id := range ids {
				status := models.ProgressStatusComplete
				if i == 0 || i == 2 {
					status = models.ProgressStatusFailed
				}
				if err := database.UpdateScanProgressStatus(id, status, "fixture"); err != nil {
					t.Fatal(err)
				}
			}
			cfg := config.DefaultConfig()
			cfg.SkipDiscovery, cfg.SkipService = true, true
			cfg.SkipUDP = phase == models.ScanTypeFullTCP
			cfg.MaxWorkers = 2
			o := NewOrchestrator(database, cfg)
			defer o.Stop()
			if err := o.Run([]string{"192.0.2.1"}); err != nil {
				t.Fatal(err)
			}
			progress, err := database.GetHostChunkProgress(host.ID, phase)
			if err != nil {
				t.Fatal(err)
			}
			if !progress.IsComplete() {
				t.Fatalf("resume left gaps: %+v", progress)
			}
			host, err = database.GetHostByID(host.ID)
			if err != nil {
				t.Fatal(err)
			}
			if host.Status != models.HostStatusComplete {
				t.Fatalf("host left in %s", host.Status)
			}
		})
	}
}

// Only the external nmap process is replaced. Scheduling, XML parsing and
// persistence all run normally, without sending network traffic.
func installFakeNmap(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then echo 'Nmap test fixture'; exit 0; fi
discovery=no
protocol=tcp
chunk=no
deep=no
selected=80
previous=
ip=192.0.2.1
for arg in "$@"; do
  if [ "$previous" = -p ]; then selected=$arg; fi
  previous=$arg
  case "$arg" in
    -sn) discovery=yes ;;
    -sU) protocol=udp ;;
    --max-retries) chunk=yes ;;
    -sV) deep=yes ;;
    192.0.2.[12]) ip=$arg ;;
  esac
done
if [ "$discovery" = no ]; then sleep 0.02; fi
if [ "$chunk" = yes ] && [ -n "$LUFTWEHT_TEST_CHUNK_DELAY" ]; then sleep "$LUFTWEHT_TEST_CHUNK_DELAY"; fi
if [ "$chunk" = yes ] && [ "$LUFTWEHT_TEST_FAIL_CHUNKS" = yes ]; then echo 'fixture scan failure' >&2; exit 1; fi
printf '<nmaprun>'
if [ "$discovery" = yes ]; then
  if [ "$LUFTWEHT_TEST_EMPTY_DISCOVERY" = yes ]; then printf '<runstats><finished exit="success"/></runstats></nmaprun>'; exit 0; fi
  for target in 192.0.2.1 192.0.2.2; do
    printf '<host><status state="up" reason="echo-reply"/><address addr="%s" addrtype="ipv4"/></host>' "$target"
  done
else
  printf '<host><status state="up" reason="echo-reply"/><address addr="%s" addrtype="ipv4"/><ports>' "$ip"
  if [ "$deep" = yes ]; then
    for port in $(printf '%s' "$selected" | tr ',' ' '); do
      printf '<port protocol="tcp" portid="%s"><state state="open"/><service name="http" product="Fixture" version="1.0"/></port>' "$port"
    done
  elif [ "$chunk" = yes ] && [ "$protocol" = tcp ]; then
    if [ "$selected" = 1-10000 ]; then printf '<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>'; fi
  elif [ "$protocol" = udp ]; then
    if [ "$selected" = 1-10000 ]; then printf '<port protocol="udp" portid="53"><state state="open"/></port>'; fi
  elif [ "$LUFTWEHT_TEST_NO_FAST_PORTS" != yes ]; then
    printf '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
  fi
  printf '</ports></host>'
fi
if [ "$discovery" = yes ] && [ "$LUFTWEHT_TEST_FAIL_DISCOVERY" = yes ]; then
  printf '<runstats><finished exit="error"/></runstats></nmaprun>'
  exit 1
fi
printf '<runstats><finished exit="success"/></runstats></nmaprun>'
`
	if err := os.WriteFile(filepath.Join(dir, "nmap"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestResumeDoesNotDependOnRediscoveryOrWidenTargets(t *testing.T) {
	installFakeNmap(t)
	t.Setenv("LUFTWEHT_TEST_EMPTY_DISCOVERY", "yes")
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.1", "198.51.100.1"} {
		if _, err := database.InsertHost(ip, "", "saved"); err != nil {
			t.Fatal(err)
		}
	}
	legacy, err := database.InsertHost("192.0.2.2", "", "saved")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateChunkJobs(legacy.ID, models.ScanTypeFullTCP, models.DefaultTCPChunks()); err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateHostStatus(legacy.ID, models.HostStatusComplete); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.SkipService = true
	o := NewOrchestrator(database, cfg)
	defer o.Stop()
	if err := o.Run([]string{"192.0.2.0/30"}); err != nil {
		t.Fatal(err)
	}
	inside, err := database.GetHostByIP("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	outside, err := database.GetHostByIP("198.51.100.1")
	if err != nil {
		t.Fatal(err)
	}
	if inside.Status != models.HostStatusComplete || outside.Status != models.HostStatusDiscovered {
		t.Fatalf("resume scope: inside=%s outside=%s", inside.Status, outside.Status)
	}
	progress, err := database.GetHostChunkProgress(legacy.ID, models.ScanTypeFullTCP)
	if err != nil {
		t.Fatal(err)
	}
	if !progress.IsComplete() {
		t.Fatal("legacy host marked complete still has unfinished chunks")
	}
}

func TestResumeCannotSilentlySkipUnfinishedUDP(t *testing.T) {
	installFakeNmap(t)
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	host, err := database.InsertHost("192.0.2.1", "", "saved")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateChunkJobs(host.ID, models.ScanTypeFullUDP, models.DefaultUDPChunks()); err != nil {
		t.Fatal(err)
	}
	o := NewOrchestrator(database, config.DefaultConfig())
	defer o.Stop()
	if err := o.Run([]string{"192.0.2.1"}); err == nil || !strings.Contains(err.Error(), "--udp") {
		t.Fatalf("expected explicit UDP resume error, got %v", err)
	}
	host, err = database.GetHostByID(host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if host.Status == models.HostStatusComplete {
		t.Fatal("unfinished UDP marked complete")
	}
}

func TestServicePersistenceFailureDoesNotReportSuccess(t *testing.T) {
	installFakeNmap(t)
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TRIGGER reject_service BEFORE UPDATE ON ports
		WHEN NEW.version != '' BEGIN SELECT RAISE(FAIL, 'fixture disk write failure'); END`); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.SkipDiscovery = true
	o := NewOrchestrator(database, cfg)
	defer o.Stop()
	if err := o.Run([]string{"192.0.2.1"}); err == nil {
		t.Error("lost service data reported success")
	}
	host, err := database.GetHostByIP("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if host.Status != models.HostStatusFailed {
		t.Fatalf("lost service data ended in %s", host.Status)
	}
}

func TestPipelineDrainsEveryStage(t *testing.T) {
	installFakeNmap(t)
	for _, tc := range []struct {
		name                 string
		skipService, skipUDP bool
	}{
		{"ports_only", true, true},
		{"tcp_and_service", false, true},
		{"tcp_and_udp", true, false},
		{"all_stages", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if err := database.Migrate(); err != nil {
				t.Fatal(err)
			}
			cfg := config.DefaultConfig()
			cfg.MaxWorkers = 4
			cfg.SkipService, cfg.SkipUDP = tc.skipService, tc.skipUDP
			o := NewOrchestrator(database, cfg)
			defer o.Stop()
			if err := o.Run([]string{"192.0.2.0/30"}); err != nil {
				t.Fatal(err)
			}
			hosts, err := database.GetAllHosts()
			if err != nil {
				t.Fatal(err)
			}
			if len(hosts) != 2 {
				t.Fatalf("got %d hosts; want 2", len(hosts))
			}
			for _, h := range hosts {
				if h.Status != models.HostStatusComplete {
					t.Errorf("%s ended in %s, want complete", h.IP, h.Status)
				}
				for _, phase := range []models.ScanType{models.ScanTypeFullTCP, models.ScanTypeFullUDP} {
					if phase == models.ScanTypeFullUDP && tc.skipUDP {
						continue
					}
					progress, err := database.GetHostChunkProgress(h.ID, phase)
					if err != nil {
						t.Fatal(err)
					}
					if progress.TotalChunks != 7 || !progress.IsComplete() {
						t.Errorf("%s %s incomplete: %+v", h.IP, phase, progress)
					}
				}
			}
		})
	}
}
