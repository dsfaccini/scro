package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchIMDSv2UserDataSuccess(t *testing.T) {
	payload := mustMarshal(t, minimalUserData())
	var sawPut, sawGet bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/api/token":
			if r.Method != http.MethodPut {
				t.Errorf("token method = %s, want PUT", r.Method)
			}
			if got := r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds"); got != IMDSTokenTTLSeconds {
				t.Errorf("token TTL header = %q, want %q", got, IMDSTokenTTLSeconds)
			}
			sawPut = true
			_, _ = w.Write([]byte("synthetic-session-token"))
		case "/latest/user-data":
			if r.Method != http.MethodGet {
				t.Errorf("user-data method = %s, want GET", r.Method)
			}
			if got := r.Header.Get("X-aws-ec2-metadata-token"); got != "synthetic-session-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			sawGet = true
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	got, err := FetchIMDSv2UserData(context.Background(), srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("FetchIMDSv2UserData failed: %v", err)
	}
	if !sawPut || !sawGet {
		t.Fatalf("expected PUT token and GET user-data, got put=%v get=%v", sawPut, sawGet)
	}
	if string(got) != string(payload) {
		t.Fatalf("unexpected user-data: %q", got)
	}
}

func TestFetchIMDSv2UserDataRejectsErrorsAndInvalidResponses(t *testing.T) {
	validPayload := mustMarshal(t, minimalUserData())
	cases := []struct {
		name      string
		handler   http.HandlerFunc
		wantErr   string
		forbidErr string
	}{
		{
			name: "token non-200",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			wantErr: "HTTP 403",
		},
		{
			name: "token redirect rejected",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "http://127.0.0.1:1/evil", http.StatusFound)
			},
			wantErr: "HTTP 302",
		},
		{
			name: "token invalid characters not echoed",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("bad token\r\nInjected: 1"))
			},
			wantErr:   "invalid session token",
			forbidErr: "Injected",
		},
		{
			name: "oversized token",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(strings.Repeat("t", MaxIMDSTokenBytes+1)))
			},
			wantErr: "exceeds",
		},
		{
			name: "user-data non-200",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/latest/api/token" {
					_, _ = w.Write([]byte("tok-secret-never-echo"))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			},
			wantErr:   "HTTP 404",
			forbidErr: "tok-secret-never-echo",
		},
		{
			name: "user-data redirect rejected",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/latest/api/token" {
					_, _ = w.Write([]byte("tok-secret-never-echo"))
					return
				}
				http.Redirect(w, r, "http://127.0.0.1:1/evil", http.StatusTemporaryRedirect)
			},
			wantErr:   "HTTP 307",
			forbidErr: "tok-secret-never-echo",
		},
		{
			name: "oversized user-data",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/latest/api/token" {
					_, _ = w.Write([]byte("tok"))
					return
				}
				_, _ = w.Write([]byte(strings.Repeat("x", MaxUserDataBytes+1)))
			},
			wantErr: "exceeds",
		},
		{
			name: "malformed user-data JSON rejected",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/latest/api/token" {
					_, _ = w.Write([]byte("tok"))
					return
				}
				_, _ = w.Write([]byte(`{"scro_tenant_settings":99}`))
			},
			wantErr: "scro_tenant_settings",
		},
		{
			name: "chunked valid user-data accepted",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/latest/api/token" {
					_, _ = w.Write([]byte("tok"))
					return
				}
				flusher, ok := w.(http.Flusher)
				if !ok {
					t.Fatal("missing Flusher")
				}
				_, _ = w.Write(validPayload[:10])
				flusher.Flush()
				_, _ = w.Write(validPayload[10:])
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			got, err := FetchIMDSv2UserData(context.Background(), srv.URL, srv.Client())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if string(got) != string(validPayload) {
					t.Fatalf("unexpected payload: %q", got)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
			if tc.forbidErr != "" && strings.Contains(err.Error(), tc.forbidErr) {
				t.Fatalf("error %q leaked forbidden string %q", err.Error(), tc.forbidErr)
			}
		})
	}
}
