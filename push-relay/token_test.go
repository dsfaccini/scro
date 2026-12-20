package main

import (
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func newTestSealer(t *testing.T) tokenSealer {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	s, err := newTokenSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRelayTokenRoundTrip(t *testing.T) {
	s := newTestSealer(t)
	want := tokenClaims{DeviceToken: testDeviceHex, Environment: "development", Kind: "storekit", Expiry: testNow.Add(time.Hour).Unix()}
	token, err := s.seal(want)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b64url.DecodeString(token)
	if err != nil {
		t.Fatalf("not base64url without padding: %v", err)
	}
	if raw[0] != 0x01 {
		t.Fatalf("version byte %#x, want 0x01", raw[0])
	}
	got, err := s.open(token, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	again, err := s.seal(want)
	if err != nil {
		t.Fatal(err)
	}
	if again == token {
		t.Fatal("two seals share a nonce")
	}
}

func TestRelayTokenRefused(t *testing.T) {
	s := newTestSealer(t)
	expiry := testNow.Add(time.Hour)
	token, err := s.seal(tokenClaims{DeviceToken: testDeviceHex, Environment: "production", Kind: "storekit", Expiry: expiry.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b64url.DecodeString(token)
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte(nil), raw...)
	flipped[len(flipped)-1] ^= 1
	version := append([]byte(nil), raw...)
	version[0] = 0x02

	cases := []struct {
		name   string
		sealer tokenSealer
		token  string
		now    time.Time
	}{
		{"wrong key", newTestSealer(t), token, testNow},
		{"past expiry", s, token, expiry.Add(time.Second)},
		{"at expiry", s, token, expiry},
		{"a bit flipped", s, b64url.EncodeToString(flipped), testNow},
		{"another version", s, b64url.EncodeToString(version), testNow},
		{"too short", s, b64url.EncodeToString(raw[:20]), testNow},
		{"not base64url", s, token + "=", testNow},
		// Go's decoder skips CR and LF, so these decode to the token's bytes.
		{"a line feed inside", s, token[:20] + "\n" + token[20:], testNow},
		{"CR LF after", s, token + "\r\n", testNow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.sealer.open(tc.token, tc.now); !errors.Is(err, errTokenExpired) {
				t.Fatalf("got %v, want errTokenExpired", err)
			}
		})
	}
	if _, err := s.open(token, expiry.Add(-time.Second)); err != nil {
		t.Fatalf("a second before expiry: %v", err)
	}
}
