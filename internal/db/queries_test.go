package db

import (
	"path/filepath"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/models"
)

func TestInsertExistingHostKeepsItsID(t *testing.T) {
	database, err := New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	first, err := database.InsertHost("192.0.2.1", "first", "192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.InsertHost("192.0.2.2", "second", "192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	again, err := database.InsertHost("192.0.2.1", "updated", "192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID {
		t.Fatalf("existing host ID changed from %d to %d", first.ID, again.ID)
	}
}

func TestPortGuessDoesNotReplaceDetectedService(t *testing.T) {
	database, err := New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	host, err := database.InsertHost("127.0.0.1", "", "lab")
	if err != nil {
		t.Fatal(err)
	}
	for _, batch := range []bool{false, true} {
		if err := database.InsertPort(host.ID, 8080, "tcp", "open", "http", "LabHTTP 1.0"); err != nil {
			t.Fatal(err)
		}
		if batch {
			err = database.InsertPorts([]models.Port{{HostID: host.ID, Port: 8080, Protocol: "tcp", State: "open", Service: "http-proxy"}})
		} else {
			err = database.InsertPort(host.ID, 8080, "tcp", "open", "http-proxy", "")
		}
		if err != nil {
			t.Fatal(err)
		}
		ports, err := database.GetOpenPorts(host.ID, "tcp")
		if err != nil {
			t.Fatal(err)
		}
		if len(ports) != 1 || ports[0].Service != "http" || ports[0].Version != "LabHTTP 1.0" {
			t.Errorf("batch=%v: detected service lost: %+v", batch, ports)
		}
	}
}

func TestResumeRejectsChangedPortPlan(t *testing.T) {
	database, err := New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	host, err := database.InsertHost("127.0.0.1", "", "lab")
	if err != nil {
		t.Fatal(err)
	}
	chunks := []models.PortChunk{{Start: 80, End: 80}, {Start: 443, End: 443}}
	if _, err := database.CreateChunkJobs(host.ID, models.ScanTypeFullTCP, chunks); err != nil {
		t.Fatal(err)
	}
	if err := database.ValidateChunkPlan(models.ScanTypeFullTCP, chunks); err != nil {
		t.Fatal(err)
	}
	for _, plan := range [][]models.PortChunk{{{Start: 80, End: 443}}, {{Start: 80, End: 80}}, models.DefaultTCPChunks()} {
		if err := database.ValidateChunkPlan(models.ScanTypeFullTCP, plan); err == nil {
			t.Errorf("accepted incompatible plan: %v", plan)
		}
	}
}
