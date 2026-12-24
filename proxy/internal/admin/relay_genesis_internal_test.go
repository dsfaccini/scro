package admin

import (
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/devices"
)

func TestGateGenesisAdmissionMatchesFenceLag1(t *testing.T) {
	t.Parallel()
	vaultID := devices.SHA256Hex([]byte("v-relay-lag1"))
	otherVault := devices.SHA256Hex([]byte("v-relay-other"))
	w0 := devices.SHA256Hex([]byte("rw0"))
	w1 := devices.SHA256Hex([]byte("rw1"))
	w2 := devices.SHA256Hex([]byte("rw2"))

	base := func() *devices.FenceRecord {
		return &devices.FenceRecord{
			V:                     1,
			VaultID:               devices.StrPtr(vaultID),
			EnforcementMode:       devices.ModeEnforced,
			EnforcementGeneration: "1",
			GlobalSignoutEpoch:    "1",
			FenceSeq:              "3",
			JournalEpoch:          "1",
			WitnessHash:           w2,
			PrevWitnessHash:       w1,
			CommitLedgerHead: devices.CommitLedgerHead{
				NextCommitSeq:            "1",
				GCFloorCommitSeq:         "0",
				ContiguousAckedCommitSeq: "0",
			},
		}
	}

	cases := []struct {
		name   string
		mutate func(*devices.FenceRecord)
		gate   string
		want   bool
	}{
		{"current witness admits", func(r *devices.FenceRecord) {}, w2, true},
		{"lag-1 prev witness admits", func(r *devices.FenceRecord) {}, w1, true},
		{"lag-2 witness rejects", func(r *devices.FenceRecord) {}, w0, false},
		{"ledger advance rejects lag-1", func(r *devices.FenceRecord) { r.CommitLedgerHead.NextCommitSeq = "2" }, w1, false},
		{"generation break rejects lag-1", func(r *devices.FenceRecord) { r.EnforcementGeneration = "2" }, w1, false},
		{"zero prev never widens", func(r *devices.FenceRecord) { r.PrevWitnessHash = devices.ZeroWitnessHash }, devices.ZeroWitnessHash, false},
		{"empty prev never widens", func(r *devices.FenceRecord) { r.PrevWitnessHash = "" }, w1, false},
		{"non-hex prev rejects", func(r *devices.FenceRecord) { r.PrevWitnessHash = "zz" }, w1, false},
		{"staged mode rejects genesis lag-1", func(r *devices.FenceRecord) { r.EnforcementMode = devices.ModeStaged }, w1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := base()
			tc.mutate(rec)
			if got := gateGenesisAdmissionMatchesFence(rec, vaultID, tc.gate); got != tc.want {
				t.Fatalf("gateGenesisAdmissionMatchesFence = %v, want %v", got, tc.want)
			}
		})
	}

	if gateGenesisAdmissionMatchesFence(base(), otherVault, w1) {
		t.Fatal("foreign-vault gate witness must reject")
	}
	if gateGenesisAdmissionMatchesFence(nil, vaultID, w1) {
		t.Fatal("nil fence must reject")
	}
	// Empty gate vault ID keeps the pre-existing caller contract (vault match
	// rechecked by the caller); lag-1 witness admission still applies.
	if !gateGenesisAdmissionMatchesFence(base(), "", w1) {
		t.Fatal("lag-1 witness with empty gate vault ID must admit")
	}
}
