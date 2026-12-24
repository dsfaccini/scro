package proxy

import (
	"os"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/ca"
)

var (
	sharedUpCAOnce     sync.Once
	sharedUpCA         *ca.CA
	sharedUpCAErr      error
	sharedBrokerCAOnce sync.Once
	sharedBrkCA        *ca.CA
	sharedBrokerCAErr  error
)

func sharedUpstreamCA(t *testing.T) *ca.CA {
	t.Helper()
	sharedUpCAOnce.Do(func() {
		dir, err := os.MkdirTemp("", "scro-proxy-test-upca-*")
		if err != nil {
			sharedUpCAErr = err
			return
		}
		sharedUpCA, sharedUpCAErr = ca.LoadOrCreate(dir, nil)
		_ = os.RemoveAll(dir)
	})
	if sharedUpCAErr != nil {
		t.Fatal(sharedUpCAErr)
	}
	return sharedUpCA
}

func sharedBrokerCA(t *testing.T) *ca.CA {
	t.Helper()
	sharedBrokerCAOnce.Do(func() {
		dir, err := os.MkdirTemp("", "scro-proxy-test-brokerca-*")
		if err != nil {
			sharedBrokerCAErr = err
			return
		}
		sharedBrkCA, sharedBrokerCAErr = ca.LoadOrCreate(dir, nil)
		_ = os.RemoveAll(dir)
	})
	if sharedBrokerCAErr != nil {
		t.Fatal(sharedBrokerCAErr)
	}
	return sharedBrkCA
}
