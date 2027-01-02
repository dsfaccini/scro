package store

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
)

func newBenchStore(b *testing.B) *Store {
	b.Helper()
	s, err := Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Update(func(st *State) error {
		st.VaultCheck = []byte{9}
		st.Passkeys = append(st.Passkeys, Passkey{
			CredentialID:    []byte{1},
			Name:            "laptop",
			PublicKey:       []byte{1},
			Alg:             -7,
			PRFSalt:         []byte{2},
			WrappedVaultKey: []byte{3},
			CreatedAt:       time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC),
			MAC:             make([]byte, 32),
		})
		for i := range 20 {
			st.Credentials = append(st.Credentials, Credential{
				ID:         fmt.Sprintf("cred-%02d", i),
				Ciphertext: make([]byte, 128),
				Allow:      []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET", "POST"}, Path: "/**"}},
				Ask:        []allowlist.Rule{{Host: "api.example.com", Methods: []string{"DELETE"}, Path: "/**"}},
				Deny:       []allowlist.Rule{},
				Inject:     []Injection{{Host: "api.example.com", Scheme: SchemeBearer}},
				Env:        []string{fmt.Sprintf("API_KEY_%02d", i)},
				MAC:        make([]byte, 32),
			})
		}
		for i := range 50 {
			st.Tokens = append(st.Tokens, Token{
				ID:          fmt.Sprintf("tok-%02d", i),
				AgentID:     fmt.Sprintf("agent-%02d", i),
				SecretHash:  make([]byte, 32),
				Credentials: []string{"cred-00", "cred-01"},
				SourceCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")},
				CreatedAt:   time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC),
				ExpiresAt:   time.Date(2027, 10, 23, 12, 0, 0, 0, time.UTC),
				MAC:         make([]byte, 32),
			})
		}
		st.StateSeq = 2
		st.StateMAC = make([]byte, 32)
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	return s
}

func BenchmarkStoreSnapshotCredentialsParallel(b *testing.B) {
	s := newBenchStore(b)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			creds := s.Snapshot().Credentials
			if len(creds) != 20 {
				b.Fatalf("len(creds) = %d, want 20", len(creds))
			}
		}
	})
}

func BenchmarkStoreCredentialsParallel(b *testing.B) {
	s := newBenchStore(b)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			creds := s.Credentials()
			if len(creds) != 20 {
				b.Fatalf("len(creds) = %d, want 20", len(creds))
			}
		}
	})
}
