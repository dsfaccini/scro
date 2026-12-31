package fetch

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/counters"
)

// CountersPath is the counter read (docs/seam.md, "Counter read").
const CountersPath = "/v1/counters"

// maxCountersRange bounds the range one counter read counts.
const maxCountersRange = 31 * 24 * time.Hour

// CounterSource gives the counts the counter read serves; the server's
// adapter implements it. Every key it returns comes from a closed list of
// internal/counters, a built-in preset's name or a gate id.
type CounterSource interface {
	// CounterInventory is what the vault holds; nil while it is locked.
	CounterInventory() *counters.Inventory
	// CounterWeek counts the records written in [since, until).
	CounterWeek(since, until time.Time) (counters.Week, error)
	// CounterLive are the counts since the proxy process started.
	CounterLive() counters.Live
	// CounterSettings are the counted settings.
	CounterSettings() counters.Settings
	// MachinesWithCanaries counts the machines with an active decoy.
	MachinesWithCanaries() uint64
}

type countersView struct {
	Inventory            *counters.Inventory `json:"inventory"`
	MachinesWithCanaries uint64              `json:"machines_with_canaries"`
	Settings             counters.Settings   `json:"settings"`
	counters.Week
	counters.Live
	StartedAt string `json:"started_at"`
}

// serveCounters answers GET /v1/counters: exact counts for the gate process's
// telemetry report. It serves no id, label, host, address or record member.
// The inventory is null while the vault is locked; every other count answers
// then too. It spends no fetch budget, writes no audit record, and logs only
// a refused read.
func (h *Handler) serveCounters(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.countersFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.countersFail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.cfg.Counters == nil {
		h.countersFail(w, http.StatusNotFound, "counters not configured")
		return
	}
	since, until, err := countersRange(r.URL.RawQuery)
	if err != nil {
		h.countersFail(w, http.StatusBadRequest, err.Error())
		return
	}
	week, err := h.cfg.Counters.CounterWeek(since, until)
	if err != nil {
		h.countersFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	view := countersView{
		Inventory:            h.cfg.Counters.CounterInventory(),
		MachinesWithCanaries: h.cfg.Counters.MachinesWithCanaries(),
		Settings:             h.cfg.Counters.CounterSettings(),
		Week:                 week,
		Live:                 h.cfg.Counters.CounterLive(),
		StartedAt:            utcSeconds(h.cfg.VaultStates.VaultState().StartedAt),
	}
	body, err := json.Marshal(view)
	if err != nil {
		h.countersFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, body)
}

// countersRange reads since and until, each exactly once and nothing else.
func countersRange(rawQuery string) (since, until time.Time, err error) {
	bad := errors.New("since and until are each one RFC 3339 UTC time, since before until, at most 31 days apart")
	q, err := url.ParseQuery(rawQuery)
	if err != nil || len(q) != 2 || len(q["since"]) != 1 || len(q["until"]) != 1 {
		return time.Time{}, time.Time{}, bad
	}
	since, err1 := time.Parse("2006-01-02T15:04:05Z", q.Get("since"))
	until, err2 := time.Parse("2006-01-02T15:04:05Z", q.Get("until"))
	if err1 != nil || err2 != nil || !since.Before(until) || until.Sub(since) > maxCountersRange {
		return time.Time{}, time.Time{}, bad
	}
	return since, until, nil
}

func (h *Handler) countersFail(w http.ResponseWriter, status int, msg string) {
	h.log.LogAttrs(context.Background(), slog.LevelInfo, "counter read refused", slog.Int("status", status), slog.String("reason", msg))
	body, err := json.Marshal(errorBody{Error: msg})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}
