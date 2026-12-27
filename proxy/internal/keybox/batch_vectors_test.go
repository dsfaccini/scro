package keybox_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// TestBatchVectors: a batch's value infos and its code reproduce the batch of
// docs/testdata/seal_key.json, as the CLI and the vault page do.
func TestBatchVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/seal_key.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Batch struct {
			OfferID           string   `json:"offer_id"`
			ValueInfos        []string `json:"value_infos"`
			ValueSealedSHA256 []string `json:"value_sealed_sha256"`
			SealedSHA256      string   `json:"sealed_sha256"`
			Code              string   `json:"code"`
		} `json:"batch"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	b := file.Batch
	id, err := base64.RawURLEncoding.DecodeString(b.OfferID)
	if err != nil || len(b.ValueInfos) == 0 || len(b.ValueInfos) != len(b.ValueSealedSHA256) {
		t.Fatalf("vector %+v, %v", b, err)
	}
	var values []keybox.SealedValue
	for i, info := range b.ValueInfos {
		if got := string(vault.OfferInfo(id, keybox.BatchValueUse(i))); got != info {
			t.Errorf("value %d info %q, want %q", i, got, info)
		}
		sum, err := hex.DecodeString(b.ValueSealedSHA256[i])
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, keybox.SealedValue{SealedSHA256: [32]byte(sum)})
	}
	sum := keybox.BatchSHA256(values)
	if got := hex.EncodeToString(sum[:]); got != b.SealedSHA256 {
		t.Errorf("sealed SHA-256 %s, want %s", got, b.SealedSHA256)
	}
	if got := vault.OfferCode(id, sum); got != b.Code {
		t.Errorf("code %s, want %s", got, b.Code)
	}
}
