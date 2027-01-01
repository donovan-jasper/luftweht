package discover

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/nmapx"
)

// Every machine gets the top 100, with the internal service ports, before any
// gets the rest of the 1000; those that answered go first, then those only
// recorded, then the silent ones.
func TestTheTop100ReachesEveryMachineBeforeTheRest(t *testing.T) {
	answered, named, silent := addr("10.0.0.2"), addr("10.0.0.3"), addr("10.0.0.5")
	f := newFixture(t, map[netip.Addr]*machine{answered: {tcp: []int{445}}})
	csv := filepath.Join(t.TempDir(), "known.csv")
	if err := os.WriteFile(csv, []byte("Name,IP Address\nfiles,10.0.0.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := base()
	c.Imports = []string{csv}
	_, jobs := pingJobs(f.run(c))

	// 1000 is in the fake top 100 and 1500 only in the top 1000; 8006 and 9389
	// are internal service ports.
	with := func(port int, a netip.Addr) (at []int) {
		for i, j := range jobs {
			tp, _ := jobPorts(j)
			if slices.Contains(tp, port) && slices.Contains(j.Targets, a) {
				at = append(at, i)
			}
		}
		return at
	}
	first := func(port int, a netip.Addr) int {
		at := with(port, a)
		if len(at) == 0 {
			t.Fatalf("port %d never sent to %s: %s", port, a, jobList(jobs))
		}
		return at[0]
	}
	for _, port := range []int{1000, 8006, 9389} {
		if !(first(port, answered) < first(port, named) && first(port, named) < first(port, silent)) {
			t.Errorf("port %d: answered at job %d, named %d, silent %d", port,
				first(port, answered), first(port, named), first(port, silent))
		}
		for n := range 8 {
			a := ip4(0, byte(n))
			if last := with(port, a); len(last) != 1 || last[0] >= first(1500, answered) {
				t.Errorf("port %d to %s at jobs %v, the rest of the 1000 from job %d", port, a, last, first(1500, answered))
			}
		}
	}
	if !(first(1500, answered) < first(1500, named) && first(1500, named) < first(1500, silent)) {
		t.Errorf("top 1000: answered at job %d, named %d, silent %d", first(1500, answered), first(1500, named), first(1500, silent))
	}
}

func jobList(jobs []nmapx.Job) (out []string) {
	for _, j := range jobs {
		out = append(out, what(j))
	}
	return out
}

// A step that asks for more than it did is sent only what is new.
func TestANewPortDoesNotRepeatProvenOnes(t *testing.T) {
	f := newFixture(t, nil)
	c := base()
	c.Known = []string{"10.0.0.1:80"}
	c.ExcludePorts = "8006"
	f.run(c)
	c.ExcludePorts = ""
	_, jobs := pingJobs(f.run(c))
	if len(jobs) == 0 {
		t.Fatal("the new port was not sent")
	}
	for _, j := range jobs {
		tp, up := jobPorts(j)
		tp = slices.DeleteFunc(tp, func(p int) bool { return p >= 30000 })
		if !slices.Equal(tp, []int{8006}) || len(up) != 0 {
			t.Errorf("sent again: %s", what(j))
		}
	}
}
