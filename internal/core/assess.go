package core

import "slices"

// Assess decides the label of one address from everything known about it.
func Assess(ev []Evidence, ports []Port, flags []string) Label {
	answered, seen := false, false
	for _, e := range ev {
		switch e.Kind {
		case KindAnswered:
			answered = true
		case KindSeen:
			seen = true
		}
	}
	for _, p := range ports {
		if p.State == StateOpen {
			answered = true
		}
	}
	switch {
	case answered && slices.Contains(flags, FlagAllPortsOpen):
		return LabelLikelyFalse
	case answered && (slices.Contains(flags, FlagResetOnlyAnswer) ||
		slices.Contains(flags, FlagTTLMismatch) ||
		slices.Contains(flags, FlagSharedMAC)):
		return LabelUnconfirmed
	case answered:
		return LabelConfirmed
	case seen:
		return LabelUnconfirmed
	default:
		return LabelRecordedSilent
	}
}
