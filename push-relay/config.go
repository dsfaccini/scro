package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// config is the relay's settings, read once at start from the environment
// variables docs/design/push-relay.md names.
type config struct {
	port          int
	tokenKey      []byte
	storeKit      storeKitPolicy
	apnsKey       *ecdsa.PrivateKey
	apnsKeyID     string
	apnsTeamID    string
	addressHeader string
}

var (
	appleIDPattern  = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	bundleIDPattern = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
)

// storeKitEnvironments are the values SCRO_RELAY_STOREKIT_ENVIRONMENTS may
// list. StoreKit's Xcode and LocalTesting transactions are signed by Xcode, not
// by a chain to Apple Root CA - G3, so no proof from them could pass.
var storeKitEnvironments = map[string]bool{"Production": true, "Sandbox": true}

// loadConfig reads the relay's environment. Its error names every variable
// that is missing or malformed, and never a value.
func loadConfig(getenv func(string) string) (config, error) {
	var c config
	var problems []error
	problem := func(name, state, want string) {
		problems = append(problems, fmt.Errorf("%s %s: want %s", name, state, want))
	}
	read := func(name, want string) string {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			problem(name, "is not set", want)
		}
		return v
	}

	c.port = 8080
	if v := strings.TrimSpace(getenv("PORT")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			problem("PORT", "is malformed", "a port number from 1 to 65535")
		}
		c.port = p
	}

	const tokenKeyWant = "32 random bytes, base64url, such as the output of openssl rand -base64 32 | tr '+/' '-_'"
	if v := read("SCRO_RELAY_TOKEN_KEY", tokenKeyWant); v != "" {
		key, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(v, "="))
		if err != nil || len(key) != 32 {
			problem("SCRO_RELAY_TOKEN_KEY", "is malformed", tokenKeyWant)
		}
		c.tokenKey = key
	}

	const bundleWant = "the app's bundle ID, such as dev.scro.app"
	if v := read("SCRO_RELAY_BUNDLE_ID", bundleWant); v != "" {
		if !bundleIDPattern.MatchString(v) {
			problem("SCRO_RELAY_BUNDLE_ID", "is malformed", bundleWant)
		}
		c.storeKit.bundleID = v
	}

	const productsWant = "the subscription's product IDs, separated by commas"
	if v := read("SCRO_RELAY_PRODUCT_IDS", productsWant); v != "" {
		c.storeKit.productIDs = map[string]bool{}
		for _, id := range strings.Split(v, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				problem("SCRO_RELAY_PRODUCT_IDS", "is malformed", productsWant)
				break
			}
			c.storeKit.productIDs[id] = true
		}
	}

	envs := strings.TrimSpace(getenv("SCRO_RELAY_STOREKIT_ENVIRONMENTS"))
	if envs == "" {
		envs = "Production,Sandbox"
	}
	c.storeKit.environments = map[string]bool{}
	for _, env := range strings.Split(envs, ",") {
		env = strings.TrimSpace(env)
		if !storeKitEnvironments[env] {
			problem("SCRO_RELAY_STOREKIT_ENVIRONMENTS", "is malformed", "Production, Sandbox or both, separated by a comma")
			break
		}
		c.storeKit.environments[env] = true
	}

	const keyWant = "the APNs key's .p8 file, as its PEM text or as the base64 of its DER bytes: a P-256 private key"
	if v := read("SCRO_RELAY_APNS_KEY", keyWant); v != "" {
		key, err := parseAPNsKey(v)
		if err != nil {
			problem("SCRO_RELAY_APNS_KEY", "is malformed", keyWant)
		}
		c.apnsKey = key
	}

	const keyIDWant = "the APNs key's ID, 10 capital letters and digits"
	if v := read("SCRO_RELAY_APNS_KEY_ID", keyIDWant); v != "" {
		if !appleIDPattern.MatchString(v) {
			problem("SCRO_RELAY_APNS_KEY_ID", "is malformed", keyIDWant)
		}
		c.apnsKeyID = v
	}

	const teamWant = "the Apple Developer team ID, 10 capital letters and digits"
	if v := read("SCRO_RELAY_APNS_TEAM_ID", teamWant); v != "" {
		if !appleIDPattern.MatchString(v) {
			problem("SCRO_RELAY_APNS_TEAM_ID", "is malformed", teamWant)
		}
		c.apnsTeamID = v
	}

	if v := strings.TrimSpace(getenv("SCRO_RELAY_ADDRESS_HEADER")); v != "" {
		c.addressHeader = http.CanonicalHeaderKey(v)
	}

	return c, errors.Join(problems...)
}

// parseAPNsKey reads the PKCS #8 P-256 key Apple issues as a .p8 file, given
// as its PEM text or as the base64 of its DER bytes for hosts whose
// variables cannot hold line breaks.
func parseAPNsKey(v string) (*ecdsa.PrivateKey, error) {
	var der []byte
	if block, _ := pem.Decode([]byte(v)); block != nil {
		der = block.Bytes
	} else {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, err
		}
		der = b
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 key")
	}
	return key, nil
}
