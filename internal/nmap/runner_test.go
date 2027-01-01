package nmap

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFailedProcessIsNotSuccessEvenWithXML(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nprintf '<nmaprun><runstats><finished exit=\"error\"/></runstats></nmaprun>'\necho 'fixture error' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "nmap"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := NewRunner("T2", false).RunRaw(context.Background(), []string{"192.0.2.1"}, time.Second); err == nil {
		t.Fatal("nonzero nmap exit was treated as a successful scan")
	}
}

func TestProcessBudgetAndCancelledWaiter(t *testing.T) {
	dir := t.TempDir()
	// A second concurrent process fails. The real scheduling path must serialize.
	script := "#!/bin/sh\nmkdir \"$LUFTWEHT_TEST_LOCK\" 2>/dev/null || exit 42\nsleep 0.04\nrmdir \"$LUFTWEHT_TEST_LOCK\"\nprintf '<nmaprun><runstats><finished exit=\"success\"/></runstats></nmaprun>'\n"
	if err := os.WriteFile(filepath.Join(dir, "nmap"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LUFTWEHT_TEST_LOCK", filepath.Join(dir, "active"))
	runner := NewLimitedRunner("T3", false, 1)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Generous: starting a new script can take seconds on a busy machine.
			if _, err := runner.RunRaw(context.Background(), nil, time.Minute); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	runner.slots <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := runner.RunRaw(ctx, nil, time.Second); err != context.Canceled {
		t.Fatalf("cancelled waiter returned %v", err)
	}
	<-runner.slots
}
