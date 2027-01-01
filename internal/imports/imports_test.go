package imports

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/donovan-jasper/luftweht/internal/core"
)

var exported = time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)

// rows renders evidence as "addr mac name".
func rows(ev []core.Evidence) string {
	var out []string
	for _, e := range ev {
		out = append(out, strings.TrimSpace(e.Addr.String()+" "+e.MAC+" "+e.Name))
	}
	return strings.Join(out, "; ")
}

var fixtures = []struct{ format, file, want string }{
	{"cisco-arp", "cisco-ios.txt", "10.0.0.1 00:11:22:33:44:55; 10.0.0.3 00:11:22:33:44:57"},
	{"cisco-arp", "cisco-nxos.txt", "10.1.1.1 00:50:56:87:12:34; 10.1.1.3 00:50:56:87:12:36"},
	{"junos-arp", "junos.txt", "10.2.0.1 00:11:22:33:44:55; 10.2.0.2 00:11:22:33:44:66"},
	{"junos-arp", "junos-names.txt", "10.2.0.1 00:11:22:33:44:55 gw.corp.local; 10.2.0.2 00:11:22:33:44:66"},
	{"isc-leases", "dhcpd.leases", "10.3.0.5 00:11:22:33:44:05 laptop; 10.3.0.6 00:11:22:33:44:06"},
	{"dnsmasq-leases", "dnsmasq.leases", "192.168.1.10 00:11:22:33:44:55 laptop; 192.168.1.11 00:11:22:33:44:56; fd00::10  v6host"},
	{"kea-csv", "kea.csv", "10.4.0.5 00:11:22:33:44:55 alpha.corp.local; 10.4.0.6 00:11:22:33:44:66"},
	{"windows-dhcp-csv", "win-dhcp.csv", "10.5.0.20 00:11:22:33:44:55 PC01.corp.local; 10.5.0.21 00:11:22:33:44:66"},
	{"windows-dhcp-csv", "win-dhcp-mmc.csv", "10.5.0.30 00:11:22:33:44:77 PC03.corp.local"},
	{"dns-zone", "db.corp", "10.6.0.1  ns1.corp.local; 10.6.0.10  www.corp.local; 10.6.0.11  www.corp.local; fd00::1  www.corp.local; 10.6.0.12  host.other.example; 10.6.0.13  corp.local"},
	{"dns-zone", "reverse.dns", "10.7.0.10  dc01.corp.local; 10.7.0.11  fs01.corp.local"},
	{"windows-dns-csv", "win-dns.csv", "10.8.0.1  dc01.corp.local; fd00::8  dc01.corp.local; 10.8.0.9  web.corp.local"},
	{"windows-dns-csv", "win-dns-mmc.txt", "10.8.1.1  dc02; 10.8.1.2  printer.corp.local"},
	{"ad-computers-csv", "ad.csv", "10.9.0.5  PC05.corp.local; 10.9.0.6  PC06; fd00::9  PC05.corp.local"},
	{"csv", "generic.csv", "10.10.0.1 00:11:22:33:44:55 switch; 10.10.0.2  =cmd|' /C calc'!A0; 10.10.0.3"},
}

func TestFixtures(t *testing.T) {
	for _, f := range fixtures {
		for _, format := range []string{f.format, "auto"} {
			ev, err := ParseFile(filepath.Join("testdata", f.file), format, exported)
			if err != nil {
				t.Errorf("%s (%s): %v", f.file, format, err)
				continue
			}
			if got := rows(ev); got != f.want {
				t.Errorf("%s (%s):\n got %s\nwant %s", f.file, format, got, f.want)
			}
			for _, e := range ev {
				if e.Kind != core.KindRecorded || e.Source != "file:"+f.format || !e.Time.Equal(exported) {
					t.Errorf("%s (%s): bad evidence %+v", f.file, format, e)
					break
				}
			}
		}
	}
}

func TestUTF16AndBOM(t *testing.T) {
	text := "\"IPAddress\",\"ClientId\",\"HostName\"\r\n\"10.0.0.9\",\"00-11-22-33-44-55\",\"pc\"\r\n"
	units := utf16.Encode([]rune(text))
	le, be := []byte{0xff, 0xfe}, []byte{0xfe, 0xff}
	for _, u := range units {
		le = append(le, byte(u), byte(u>>8))
		be = append(be, byte(u>>8), byte(u))
	}
	for name, data := range map[string]string{"le": string(le), "be": string(be), "utf8": "\ufeff" + text} {
		ev, err := Parse(strings.NewReader(data), "auto", exported)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := rows(ev); got != "10.0.0.9 00:11:22:33:44:55 pc" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestErrors(t *testing.T) {
	cases := []struct{ name, format, data string }{
		{"empty", "auto", ""},
		{"unknown text", "auto", "hello\nworld\n"},
		{"unknown format", "nope", "ip\n10.0.0.1\n"},
		{"no address parses", "csv", "ip,name\nnot-an-ip,x\n"},
		{"unusable addresses only", "csv", "ip\n0.0.0.0\n224.0.0.1\n255.255.255.255\n127.0.0.1\n"},
		{"mac table has no addresses", "cisco-arp", "Vlan Mac Address Type Ports\n 10 0011.2233.4455 DYNAMIC Gi1/0/1\n"},
		{"csv without ip column", "csv", "name,mac\nx,00:11:22:33:44:55\n"},
		{"wrong format", "junos-arp", "ip,name\n10.0.0.1,x\n"},
	}
	for _, c := range cases {
		if ev, err := Parse(strings.NewReader(c.data), c.format, exported); err == nil {
			t.Errorf("%s: want error, got %s", c.name, rows(ev))
		}
	}
	if _, err := ParseFile(filepath.Join(t.TempDir(), "missing"), "auto", exported); err == nil {
		t.Error("missing file: want error")
	}
}

func TestNamesCleanedAndDuplicatesDropped(t *testing.T) {
	ev, err := Parse(strings.NewReader("ip,name\n10.0.0.1,\"a\x1b[31m\x00b.\"\n10.0.0.1,\"a[31mb\"\n"), "csv", exported)
	if err != nil {
		t.Fatal(err)
	}
	if got := rows(ev); got != "10.0.0.1  a[31mb" {
		t.Errorf("%q", got)
	}
}

func TestZeroExportTimeUsesFileTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.csv")
	if err := os.WriteFile(path, []byte("ip\n10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, exported, exported); err != nil {
		t.Fatal(err)
	}
	ev, err := ParseFile(path, "auto", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !ev[0].Time.Equal(exported) {
		t.Errorf("time = %v", ev[0].Time)
	}
}

func TestZoneIncludeIsNotFollowed(t *testing.T) {
	ev, err := Parse(strings.NewReader("$INCLUDE /etc/hosts\n$ORIGIN x.test.\na IN A 10.0.0.1\n"), "dns-zone", exported)
	if err != nil {
		t.Fatal(err)
	}
	if got := rows(ev); got != "10.0.0.1  a.x.test" {
		t.Errorf("%q", got)
	}
}
