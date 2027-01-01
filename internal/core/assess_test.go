package core

import "testing"

func TestAssess(t *testing.T) {
	answered := []Evidence{{Kind: KindAnswered}}
	seen := []Evidence{{Kind: KindSeen}}
	recorded := []Evidence{{Kind: KindRecorded}}
	open := []Port{{Proto: "tcp", Number: 445, State: StateOpen}}
	cases := []struct {
		name  string
		ev    []Evidence
		ports []Port
		flags []string
		want  Label
	}{
		{"answered", answered, nil, nil, LabelConfirmed},
		{"open port is an answer", recorded, open, nil, LabelConfirmed},
		{"seen only", seen, nil, nil, LabelUnconfirmed},
		{"recorded only", recorded, nil, nil, LabelRecordedSilent},
		{"every control port open", answered, open, []string{FlagAllPortsOpen}, LabelLikelyFalse},
		{"reset only", answered, nil, []string{FlagResetOnlyAnswer}, LabelUnconfirmed},
		{"identical ports alone does not demote", answered, open, []string{FlagIdenticalPorts}, LabelConfirmed},
	}
	for _, c := range cases {
		if got := Assess(c.ev, c.ports, c.flags); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}
