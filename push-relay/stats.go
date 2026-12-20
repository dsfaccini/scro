package main

import (
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"
)

// The outcomes the relay counts per route. panic counts a handler's panic.
var (
	registerOutcomes = []string{"ok", "bad_request", "proof", "rate_limited", "panic"}
	sendOutcomes     = []string{"sent", "bad_request", "expired", "unregistered", "rate_limited", "apns_error", "panic"}
)

// stats holds the relay's counts until the next flush. They are its only log
// of requests: never a device token, relay token, proof, address or notice
// (push-relay.md §5).
type stats struct {
	mu             sync.Mutex
	register       map[string]int64
	send           map[string]int64
	sendBackground map[string]int64
	proofChecks    map[string]int64
	apnsReasons    map[string]int64
}

func newStats() *stats {
	s := &stats{}
	s.reset()
	return s
}

func (s *stats) reset() {
	s.register = map[string]int64{}
	s.send = map[string]int64{}
	s.sendBackground = map[string]int64{}
	s.proofChecks = map[string]int64{}
	s.apnsReasons = map[string]int64{}
}

func (s *stats) countRegister(outcome string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.register[outcome]++
}

func (s *stats) countSend(outcome string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.send[outcome]++
}

func (s *stats) countSendBackground(outcome string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sendBackground[outcome]++
}

// countProof counts a registration refused by the named check of
// push-relay.md §2.
func (s *stats) countProof(check string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.register["proof"]++
	s.proofChecks[check]++
}

// countAPNsReason counts a reason APNs gave for refusing a notice.
func (s *stats) countAPNsReason(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apnsReasons[reason]++
}

// flush writes one line of the counts since the last flush, then zeroes them.
func (s *stats) flush(log *slog.Logger, window time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	log.Info("counts",
		slog.Int64("window_s", int64(window.Seconds())),
		group("register", registerOutcomes, s.register),
		group("send", sendOutcomes, s.send),
		group("send_background", sendOutcomes, s.sendBackground),
		group("proof_checks", slices.Sorted(maps.Keys(s.proofChecks)), s.proofChecks),
		group("apns_reasons", slices.Sorted(maps.Keys(s.apnsReasons)), s.apnsReasons),
	)
	s.reset()
}

func group(name string, keys []string, m map[string]int64) slog.Attr {
	attrs := make([]slog.Attr, len(keys))
	for i, k := range keys {
		attrs[i] = slog.Int64(k, m[k])
	}
	return slog.Attr{Key: name, Value: slog.GroupValue(attrs...)}
}
