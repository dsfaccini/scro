package store

import (
	"fmt"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
)

func TestStoreCredentialsImmutableAndConcurrent(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(st *State) error {
		if err := setUp(st); err != nil {
			return err
		}
		st.Credentials = []Credential{{
			ID:         "cred-1",
			Ciphertext: []byte("original-ciphertext"),
			Allow:      []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}},
			Ask:        []allowlist.Rule{{Host: "api.example.com", Methods: []string{"POST"}, Path: "/**"}},
			Deny:       []allowlist.Rule{},
			Inject:     []Injection{{Host: "api.example.com", Scheme: SchemeBearer}},
			Env:        []string{"EXAMPLE_API_KEY"},
			MAC:        make([]byte, 32),
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Mutating returned credentials, slices, and nested rules must not affect the store snapshot.
	creds := s.Credentials()
	creds[0].ID = "mutated"
	creds[0].Ciphertext[0] = 'X'
	creds[0].Allow[0].Methods[0] = "DELETE"
	creds[0].Ask[0].Methods[0] = "DELETE"
	creds[0].Env[0] = "EVIL"

	fresh := s.Credentials()
	if fresh[0].ID != "cred-1" || string(fresh[0].Ciphertext) != "original-ciphertext" ||
		fresh[0].Allow[0].Methods[0] != "GET" || fresh[0].Ask[0].Methods[0] != "POST" ||
		fresh[0].Env[0] != "EXAMPLE_API_KEY" {
		t.Fatalf("store snapshot was mutated by caller: %+v", fresh[0])
	}

	// Concurrent reads and writes under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				list := s.Credentials()
				if len(list) == 0 {
					t.Errorf("expected non-empty credentials")
					return
				}
				_, _ = s.Credential(list[0].ID)
				_ = s.IsCredentialRetired("cred-retired")
				_ = s.StateSeq()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 10 {
			if err := s.Update(func(st *State) error {
				st.Credentials[0].Ciphertext = []byte(fmt.Sprintf("rotated-ciphertext-%d", i))
				st.StateSeq++
				return nil
			}); err != nil {
				t.Errorf("Update %d: %v", i, err)
				return
			}
		}
	}()
	wg.Wait()
}
