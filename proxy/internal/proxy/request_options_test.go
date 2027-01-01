package proxy

import (
	"encoding/base64"
	"net/http"
	"testing"
)

func TestParseConnectRequestOptionsSuffix(t *testing.T) {
	h := http.Header{}
	auth := base64.StdEncoding.EncodeToString([]byte("agent+session1~h=0,r=45000,n=ntk_1234567890abcdef1234:scro_secret"))
	h.Set("Proxy-Authorization", "Basic "+auth)
	opts := parseConnectRequestOptions(h, false)
	if opts.holdMillis == nil || *opts.holdMillis != 0 {
		t.Fatalf("holdMillis = %v, want 0", opts.holdMillis)
	}
	if opts.replyTimeoutMillis == nil || *opts.replyTimeoutMillis != 45000 {
		t.Fatalf("replyTimeoutMillis = %v, want 45000", opts.replyTimeoutMillis)
	}
	if opts.agentNote != "ntk_1234567890abcdef1234" {
		t.Fatalf("agentNote = %q, want staged token", opts.agentNote)
	}
}

func TestParseConnectRequestOptionsHeaderRequiresKeyProof(t *testing.T) {
	h := http.Header{}
	h.Set(requestOptionsHeader, `{"hold_millis":120000,"reply_timeout_millis":0,"agent_note":"Cleaning up preview fork"}`)
	unverified := parseConnectRequestOptions(h, false)
	if unverified.holdMillis != nil || unverified.replyTimeoutMillis != nil || unverified.agentNote != "" {
		t.Fatalf("unverified header must be ignored, got %+v", unverified)
	}
	verified := parseConnectRequestOptions(h, true)
	if verified.holdMillis == nil || *verified.holdMillis != maxRequestHoldMillis {
		t.Fatalf("holdMillis = %v, want clamped %d", verified.holdMillis, maxRequestHoldMillis)
	}
	if verified.replyTimeoutMillis == nil || *verified.replyTimeoutMillis != 0 {
		t.Fatalf("replyTimeoutMillis = %v, want 0", verified.replyTimeoutMillis)
	}
	if verified.agentNote != "Cleaning up preview fork" {
		t.Fatalf("agentNote = %q", verified.agentNote)
	}
}
