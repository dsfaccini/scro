package canaries

import (
	"time"
)

// CountIncidents counts by kind the incidents first recorded in [since, until).
func (m *Manager) CountIncidents(since, until time.Time) map[string]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]uint64{}
	for _, inc := range m.incidents {
		if at, ok := parseUTCSeconds(inc.FirstOccurredAt); ok && !at.Before(since) && at.Before(until) {
			out[inc.Kind]++
		}
	}
	return out
}

// MachinesWithActiveDecoys counts the enrolled machines with at least one
// active decoy.
func (m *Manager) MachinesWithActiveDecoys() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	machines := map[string]bool{}
	for _, d := range m.decoys {
		if d.State == StateActive {
			machines[d.AgentID] = true
		}
	}
	return uint64(len(machines))
}
