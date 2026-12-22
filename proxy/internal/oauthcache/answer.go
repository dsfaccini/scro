package oauthcache

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// ParseTokenAnswer reads a token endpoint's answer: a bearer access token of
// at most maxToken bytes of printable ASCII and a lifetime of 60 s to 24 h,
// given as a number or a decimal string. The token stays in bytes, so the
// caller can zero it.
func ParseTokenAnswer(data []byte, maxToken int) ([]byte, time.Duration, error) {
	var a struct {
		AccessToken json.RawMessage `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		TokenType   string          `json:"token_type"`
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, 0, errors.New("answer is not JSON")
	}
	defer clear(a.AccessToken)
	t := a.AccessToken
	if !strings.EqualFold(a.TokenType, "Bearer") || len(t) < 3 || len(t) > maxToken+2 || t[0] != '"' || t[len(t)-1] != '"' || !printable(t[1:len(t)-1]) {
		return nil, 0, errors.New("answer holds no bearer token")
	}
	secs, err := strconv.Atoi(strings.Trim(string(a.ExpiresIn), `"`))
	if err != nil || secs < 60 || secs > 86400 {
		return nil, 0, errors.New("expires_in is not 60 to 86400")
	}
	return bytes.Clone(t[1 : len(t)-1]), time.Duration(secs) * time.Second, nil
}

// printable reports whether b is printable ASCII with no space, quote or
// backslash, so a JSON string of it needs no escape.
func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}
