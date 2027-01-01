package main

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/db"
	"github.com/donovan-jasper/luftweht/internal/models"
)

func TestViewerRejectsMissingDatabaseWithoutCreatingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	for _, password := range []string{"", "fixture"} {
		if _, err := NewServer(path, password); err == nil {
			t.Fatal("missing database looked healthy")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("viewer created missing database: %v", err)
		}
	}
}

func TestBackupIncludesUncheckpointedWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.db")
	database, err := db.New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("PRAGMA wal_autocheckpoint=0"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.InsertHost("127.0.0.1", "fresh", "lab"); err != nil {
		t.Fatal(err)
	}
	// The viewer can be read-only while a scanner is still writing.
	reader, err := sql.Open("sqlite3", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	server := &Server{db: reader, dbPath: path}
	response := httptest.NewRecorder()
	server.handleBackup(response, httptest.NewRequest("GET", "/api/backup", nil))
	if response.Code != 200 {
		t.Fatalf("backup failed: %s", response.Body.String())
	}
	backupPath := filepath.Join(t.TempDir(), "download.db")
	if err := os.WriteFile(backupPath, response.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	backup, err := sql.Open("sqlite3", backupPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer backup.Close()
	var count int
	if err := backup.QueryRow("SELECT COUNT(*) FROM hosts WHERE hostname='fresh'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("backup lost live writes: found %d hosts", count)
	}
}

func TestStatsCountDiscoveredHostsAsPending(t *testing.T) {
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	for i, status := range []models.HostStatus{models.HostStatusDiscovered, models.HostStatusDiscovered, models.HostStatusFullTCPScanning, models.HostStatusComplete, models.HostStatusFailed} {
		host, err := database.InsertHost(string(rune('a'+i)), "", "fixture")
		if err != nil {
			t.Fatal(err)
		}
		if err := database.UpdateHostStatus(host.ID, status); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := (&Server{db: database.DB}).getStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalHosts != 5 || stats.ScansPending != 3 || stats.ScansCompleted != 1 || stats.ScansFailed != 1 {
		t.Fatalf("incorrect host progress: %+v", stats)
	}
}

func TestHostPortFilterIncludesOnlyOpenPorts(t *testing.T) {
	database, err := db.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	first, err := database.InsertHost("192.0.2.1", "web", "192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	second, err := database.InsertHost("192.0.2.2", "other", "192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct {
		id    int64
		state string
	}{{first.ID, "open"}, {second.ID, "closed"}} {
		if err := database.InsertPort(p.id, 443, "tcp", p.state, "https", ""); err != nil {
			t.Fatal(err)
		}
	}
	server := &Server{db: database.DB}
	// The handler looks up service guesses while iterating hosts.
	database.SetMaxOpenConns(2)
	for _, tc := range []struct {
		query       string
		count, code int
	}{
		{"?port=443", 1, 200}, {"?port=8080", 0, 200}, {"", 2, 200},
		{"?port=oops", 0, 400}, {"?port=65536", 0, 400},
	} {
		t.Run(tc.query, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.handleHosts(response, httptest.NewRequest("GET", "/api/hosts"+tc.query, nil))
			if response.Code != tc.code {
				t.Fatalf("status %d; want %d", response.Code, tc.code)
			}
			if tc.code != 200 {
				return
			}
			var hosts []Host
			if err := json.Unmarshal(response.Body.Bytes(), &hosts); err != nil {
				t.Fatal(err)
			}
			if len(hosts) != tc.count {
				t.Fatalf("got %d hosts; want %d", len(hosts), tc.count)
			}
			if tc.count == 1 && hosts[0].IP != "192.0.2.1" {
				t.Fatalf("wrong host: %+v", hosts[0])
			}
		})
	}
}
