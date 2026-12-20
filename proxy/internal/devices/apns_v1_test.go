package devices_test

import (
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/devices"
)

func TestAPNsV1DestinationSHA256SharedVector(t *testing.T) {
	// Matches gate/apps/web/src/server/notify/signed-notice.test.ts byte-for-byte.
	const (
		recipientPub = "BBHeJKLCUcd3VzysXqAl5GfyCOUdv_mPxU9mYcvlZYOwN4gvShyil-YKvNvDg22EvI-mlsd0QPktD1g36QoA58UoS0R3VNXe6IyYZTO2kBrrMXdobQro-zMYRBSr5sFxOg"
		namespace    = "ZDoIZ1k65dTGYJdJcoTTE2kPI1yGspTekkeORGgos-s"
		pairingID    = "AQIDBAUGBwgJCgsMDQ4PEA"
		wantDigest   = "36d6c3d50a20373923e7b088e19f472cebef9babef3bd154d1d053c595b2c97b"
	)
	relayToken := strings.Repeat("r", 120)

	got, err := devices.APNsV1DestinationSHA256(recipientPub, relayToken, pairingID, namespace)
	if err != nil {
		t.Fatalf("APNsV1DestinationSHA256 failed: %v", err)
	}
	if got != wantDigest {
		t.Fatalf("digest mismatch: got %s, want %s", got, wantDigest)
	}

	// Domain separation: reject wrong key curve (P-256), bad token length, bad pairing ID, bad namespace.
	if _, err := devices.APNsV1DestinationSHA256("B"+strings.Repeat("A", 86), relayToken, pairingID, namespace); err == nil {
		t.Fatal("expected P-256 / invalid key to be rejected")
	}
	if _, err := devices.APNsV1DestinationSHA256(recipientPub, "short", pairingID, namespace); err == nil {
		t.Fatal("expected short relay token to be rejected")
	}
	if _, err := devices.APNsV1DestinationSHA256(recipientPub, relayToken, "bad", namespace); err == nil {
		t.Fatal("expected invalid pairing_id to be rejected")
	}
	if _, err := devices.APNsV1DestinationSHA256(recipientPub, relayToken, pairingID, "bad"); err == nil {
		t.Fatal("expected invalid namespace to be rejected")
	}
}
