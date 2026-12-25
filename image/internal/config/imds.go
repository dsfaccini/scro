package config

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// DefaultIMDSBaseURL is the link-local EC2 instance metadata service endpoint.
const DefaultIMDSBaseURL = "http://169.254.169.254"

// IMDSTokenTTLSeconds requests a short-lived IMDSv2 session token for boot-time user-data retrieval.
const IMDSTokenTTLSeconds = "60"

// MaxIMDSTokenBytes caps the IMDSv2 session token body read at boot.
const MaxIMDSTokenBytes = 1024

// DefaultIMDSTimeout bounds each IMDSv2 HTTP request.
const DefaultIMDSTimeout = 3 * time.Second

func isValidIMDSToken(tok string) bool {
	if tok == "" || len(tok) > MaxIMDSTokenBytes {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 0x21 || tok[i] > 0x7e {
			return false
		}
	}
	return true
}

func newIMDSClient() *http.Client {
	return &http.Client{
		Timeout: DefaultIMDSTimeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func readLimited(r io.Reader, max int64, label string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", label, max)
	}
	return data, nil
}

// FetchIMDSv2UserData exchanges a short-lived IMDSv2 session token and retrieves
// bounded, validated tenant user-data from baseURL without following redirects
// or using environment HTTP proxies. Token and payload values are never included
// in returned errors.
func FetchIMDSv2UserData(ctx context.Context, baseURL string, client *http.Client) ([]byte, error) {
	if client == nil {
		client = newIMDSClient()
	} else {
		// Copy client value to enforce redirect refusal without mutating caller state.
		c := *client
		c.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		client = &c
	}
	base := strings.TrimRight(baseURL, "/")

	tokenReq, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/latest/api/token", nil)
	if err != nil {
		return nil, fmt.Errorf("build IMDSv2 token request: %w", err)
	}
	tokenReq.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", IMDSTokenTTLSeconds)
	tokenResp, err := client.Do(tokenReq)
	if err != nil {
		return nil, fmt.Errorf("IMDSv2 token request failed: %w", err)
	}
	tokenBody, readErr := readLimited(tokenResp.Body, MaxIMDSTokenBytes, "IMDSv2 token")
	_ = tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("IMDSv2 token endpoint returned HTTP %d", tokenResp.StatusCode)
	}
	if readErr != nil {
		return nil, readErr
	}
	token := strings.TrimSpace(string(tokenBody))
	if !isValidIMDSToken(token) {
		return nil, errors.New("IMDSv2 returned invalid session token")
	}

	udReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/latest/user-data", nil)
	if err != nil {
		return nil, fmt.Errorf("build IMDSv2 user-data request: %w", err)
	}
	udReq.Header.Set("X-aws-ec2-metadata-token", token)
	udResp, err := client.Do(udReq)
	if err != nil {
		return nil, fmt.Errorf("IMDSv2 user-data request failed: %w", err)
	}
	raw, readErr := readLimited(udResp.Body, MaxUserDataBytes, "IMDSv2 user-data")
	_ = udResp.Body.Close()
	if udResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("IMDSv2 user-data endpoint returned HTTP %d", udResp.StatusCode)
	}
	if readErr != nil {
		return nil, readErr
	}
	if _, err := ParseUserData(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
