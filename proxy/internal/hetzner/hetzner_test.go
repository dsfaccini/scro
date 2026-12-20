package hetzner

import (
	"encoding/json"
	"testing"
)

func TestHetznerHelpers(t *testing.T) {
	if !IsHost("api.hetzner.cloud") || IsHost("api.hetzner.com") {
		t.Fatal("IsHost mismatch")
	}
	status, body := RefusalBody(403, "scro: denied <x> & y")
	if status != 403 {
		t.Fatalf("status = %d", status)
	}
	var got struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Error.Code != CodeDenied || got.Error.Message != "scro: denied <x> & y" {
		t.Fatalf("body = %s", body)
	}
}
