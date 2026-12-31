package presets

import (
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// Names returns every preset's name, in All's order.
func Names() []string {
	var out []string
	for _, p := range All() {
		out = append(out, p.Name)
	}
	return out
}

// CounterName is the preset telemetry counts c under. The credential record
// holds no preset: it is the longest preset name that starts c's id (an id is
// the preset's name, "-" and a random suffix, C149), else the one preset whose
// hosts all of c's allow and ask rules name, else counters.Custom.
func CounterName(c store.Credential) string {
	name := ""
	for _, p := range All() {
		if (c.ID == p.Name || strings.HasPrefix(c.ID, p.Name+"-")) && len(p.Name) > len(name) {
			name = p.Name
		}
	}
	if name != "" {
		return name
	}
	rules := slices.Concat(c.Allow, c.Ask)
	if len(rules) == 0 {
		return counters.Custom
	}
	var naming []string
	for _, p := range All() {
		if !p.AnyHost() && !slices.ContainsFunc(rules, func(r allowlist.Rule) bool {
			h, err := allowlist.CanonicalHost(r.Host)
			return err != nil || !p.names(h)
		}) {
			naming = append(naming, p.Name)
		}
	}
	if len(naming) == 1 {
		return naming[0]
	}
	return counters.Custom
}

// CounterNameOfHost is the first preset that names host, a canonical
// host:port, else counters.Custom.
func CounterNameOfHost(host string) string {
	for _, p := range All() {
		if !p.AnyHost() && p.names(host) {
			return p.Name
		}
	}
	return counters.Custom
}
