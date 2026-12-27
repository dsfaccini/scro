package attestation

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type azureTestChain struct {
	leafDER  []byte
	leafPEM  []byte
	interDER []byte
	interPEM []byte
	rootDER  []byte
	rootPEM  []byte
}

func makeAzureTestChain(t *testing.T) azureTestChain {
	t.Helper()
	now := time.Now()
	makeKey := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	signCert := func(tmpl, parent *x509.Certificate, pub any, signer *ecdsa.PrivateKey) ([]byte, *x509.Certificate) {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return der, cert
	}

	rootKey := makeKey()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ARK-Genoa-Test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, rootCert := signCert(rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)

	interKey := makeKey()
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ASK-Genoa-Test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	interDER, interCert := signCert(interTmpl, rootCert, &interKey.PublicKey, rootKey)

	leafKey := makeKey()
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "VCEK-Genoa-Test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  false,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	leafDER, _ := signCert(leafTmpl, interCert, &leafKey.PublicKey, interKey)

	toPEM := func(der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return azureTestChain{
		leafDER:  leafDER,
		leafPEM:  toPEM(leafDER),
		interDER: interDER,
		interPEM: toPEM(interDER),
		rootDER:  rootDER,
		rootPEM:  toPEM(rootDER),
	}
}

func makeSyntheticAzureReport(runtimeBytes, policy []byte) []byte {
	rep := make([]byte, ReportSize)
	rdHash := sha256.Sum256(runtimeBytes)
	copy(rep[snpReportDataOffset:snpReportDataOffset+32], rdHash[:])
	meas := bytes.Repeat([]byte{0x1b}, snpMeasurementEnd-snpMeasurementOffset)
	copy(rep[snpMeasurementOffset:snpMeasurementEnd], meas)
	hd := sha256.Sum256(policy)
	copy(rep[snpHostDataOffset:snpHostDataEnd], hd[:])
	rid := bytes.Repeat([]byte{0x3b}, snpReportIDEnd-snpReportIDOffset)
	copy(rep[snpReportIDOffset:snpReportIDEnd], rid)
	return rep
}

func makeSyntheticMAAToken(report []byte, overrides map[string]any) string {
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "maa-test-kid"})
	claims := map[string]any{
		"iss":                             "https://synthetic.attest.azure.net",
		"x-ms-sevsnpvm-reportdata":        hex.EncodeToString(report[snpReportDataOffset:snpReportDataEnd]),
		"x-ms-sevsnpvm-reportid":          hex.EncodeToString(report[snpReportIDOffset:snpReportIDEnd]),
		"x-ms-sevsnpvm-hostdata":          hex.EncodeToString(report[snpHostDataOffset:snpHostDataEnd]),
		"x-ms-sevsnpvm-launchmeasurement": hex.EncodeToString(report[snpMeasurementOffset:snpMeasurementEnd]),
	}
	for k, v := range overrides {
		claims[k] = v
	}
	claimsBytes, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc(header) + "." + enc(claimsBytes) + "." + enc([]byte("synthetic-signature"))
}

func makeTHIMEndorsements(chain azureTestChain, reverseChain bool) []byte {
	chainPEM := append(bytes.Clone(chain.interPEM), chain.rootPEM...)
	if reverseChain {
		chainPEM = append(bytes.Clone(chain.rootPEM), chain.interPEM...)
	}
	raw, _ := json.Marshal(map[string]string{
		"vcekCert":         string(chain.leafPEM),
		"certificateChain": string(chainPEM),
		"tcbm":             "0000000000000000",
		"cacheControl":     "86400",
	})
	return raw
}

func validAzureBindings() (proxyCA func() string, b HostedBindings) {
	return func() string { return strings.Repeat("a", 64) }, HostedBindings{
		SettingsSHA256: strings.Repeat("b", 64),
		VaultTLSSPKI:   func() (string, error) { return strings.Repeat("c", 64), nil },
		UITLSSPKI:      func() (string, error) { return strings.Repeat("d", 64), nil },
	}
}

func TestNewAzureSKRServiceValidation(t *testing.T) {
	policy := []byte("package policy\n")
	chain := makeAzureTestChain(t)

	for _, bad := range []string{
		"",
		"https://127.0.0.1:8080",
		"http://example.com:8080",
		"http://10.0.0.5:8080",
		"http://user:pass@127.0.0.1:8080",
		"http://127.0.0.1:8080/attest",
		"http://127.0.0.1:8080?x=1",
		"http://127.0.0.1:8080#frag",
	} {
		if _, err := NewAzureSKRService(AzureSKRConfig{
			Endpoint:    bad,
			MAAEndpoint: "sharedeus.eus.attest.azure.net",
			CCEPolicy:   policy,
		}); err == nil {
			t.Errorf("expected error for invalid SKR endpoint %q", bad)
		}
	}

	for _, bad := range []string{
		"",
		" ",
		" http://sharedeus.eus.attest.azure.net",
		"sharedeus.eus.attest.azure.net ",
		"http://sharedeus.eus.attest.azure.net",
		"HTTPS://sharedeus.eus.attest.azure.net",
		"https://",
		"https://:443",
		"https://user:pass@sharedeus.eus.attest.azure.net",
		"https://@sharedeus.eus.attest.azure.net",
		"https://sharedeus.eus.attest.azure.net/path",
		"https://sharedeus.eus.attest.azure.net//",
		"https://sharedeus.eus.attest.azure.net?a=1",
		"https://sharedeus.eus.attest.azure.net?",
		"https://sharedeus.eus.attest.azure.net#frag",
		"https://sharedeus.eus.attest.azure.net#",
		"https://sharedeus.eus.attest.azure.net:443",
		"https://sharedeus.eus.attest.azure.net:8443",
		"https://sharedeus.eus.attest.azure.net:",
		"https://127.0.0.1",
		"https://169.254.169.254",
		"https://[::1]",
		"https://sharedeus%2eazure.net",
		"https://sharedeus.eus.attest.azure.net\\@evil.com",
		"https://sharedeus.eus.attest.azure.net\n",
		"https://sharedeus.eus.attest.azure.net\x00",
		"127.0.0.1",
		"169.254.169.254",
		"::1",
		"[::1]",
		"127.1",
		"0177.0.0.1",
		"0x7f.0.0.1",
		"0x7f000001",
		"2130706433",
		"127.0.0.0x1",
		"localhost",
		"sharedeus.eus.attest.azure.net/path",
		"sharedeus.eus.attest.azure.net:443",
		"sharedeus.eus.attest.azure.net.",
		".sharedeus.eus.attest.azure.net",
		"sharedeus..azure.net",
		"-sharedeus.azure.net",
		"sharedeus-.azure.net",
		"sharedeus%2eazure.net",
		"sharedeus\\@evil.com",
		"sharedeus.eus.attest.azure.net\x00",
		"sharedeus.eus.attest.azure.net\x7f",
	} {
		if _, err := NewAzureSKRService(AzureSKRConfig{
			Endpoint:    "http://127.0.0.1:8080",
			MAAEndpoint: bad,
			CCEPolicy:   policy,
		}); err == nil {
			t.Errorf("expected error for invalid MAA endpoint %q", bad)
		}
	}

	if _, err := NewAzureSKRService(AzureSKRConfig{
		Endpoint:    "http://127.0.0.1:8080",
		MAAEndpoint: "sharedeus.eus.attest.azure.net",
		CCEPolicy:   nil,
	}); err == nil {
		t.Fatal("expected error for empty CCE policy")
	}

	if _, err := NewAzureSKRService(AzureSKRConfig{
		Endpoint:    "http://127.0.0.1:8080",
		MAAEndpoint: "sharedeus.eus.attest.azure.net",
		CCEPolicy:   make([]byte, MaxCCEPolicySize+1),
	}); err == nil {
		t.Fatal("expected error for oversized CCE policy")
	}

	if _, err := NewAzureSKRService(AzureSKRConfig{
		Endpoint:        "http://127.0.0.1:8080",
		MAAEndpoint:     "sharedeus.eus.attest.azure.net",
		CCEPolicy:       policy,
		IntermediateDER: chain.interDER,
	}); err == nil {
		t.Fatal("expected error when only IntermediateDER is set")
	}

	for _, okEP := range []string{"http://127.0.0.1:8080", "http://[::1]:8080", "http://localhost:8080"} {
		for _, okMAA := range []string{"sharedeus.eus.attest.azure.net", "https://sharedeus.eus.attest.azure.net"} {
			if _, err := NewAzureSKRService(AzureSKRConfig{
				Endpoint:    okEP,
				MAAEndpoint: okMAA,
				CCEPolicy:   policy,
			}); err != nil {
				t.Errorf("unexpected error for (%q, %q): %v", okEP, okMAA, err)
			}
		}
	}
}

func TestAzureSKRServiceBuildBundleVariants(t *testing.T) {
	chain := makeAzureTestChain(t)
	policy := []byte("synthetic azure CCE policy\n")
	proxyCA, bindings := validAzureBindings()

	tests := []struct {
		name         string
		maaEndpoint  string
		endorsements []byte
		certChain    func() (leaf, intermediate, root []byte, err error)
		interDER     []byte
		rootDER      []byte
	}{
		{
			name:         "THIM JSON endorsements",
			maaEndpoint:  "sharedeus.eus.attest.azure.net",
			endorsements: makeTHIMEndorsements(chain, false),
		},
		{
			name:         "THIM JSON endorsements with reversed chain and https MAA",
			maaEndpoint:  "https://sharedeus.eus.attest.azure.net",
			endorsements: makeTHIMEndorsements(chain, true),
		},
		{
			name:         "concatenated PEM endorsements",
			maaEndpoint:  "sharedeus.eus.attest.azure.net",
			endorsements: append(append(bytes.Clone(chain.leafPEM), chain.interPEM...), chain.rootPEM...),
		},
		{
			name:         "leaf-only endorsements with fallback ASK and ARK",
			maaEndpoint:  "sharedeus.eus.attest.azure.net",
			endorsements: chain.leafPEM,
			interDER:     chain.interDER,
			rootDER:      chain.rootDER,
		},
		{
			name:        "empty endorsements with CertChain callback",
			maaEndpoint: "sharedeus.eus.attest.azure.net",
			certChain: func() ([]byte, []byte, []byte, error) {
				return chain.leafDER, chain.interDER, chain.rootDER, nil
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var lastReport []byte
			var seenMAA string
			var seenRuntimeCombined, seenRuntimeMAA string

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					http.Error(w, "method", http.StatusMethodNotAllowed)
					return
				}
				switch r.URL.Path {
				case "/attest/combined":
					var req struct {
						RuntimeData string `json:"runtime_data"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						http.Error(w, "bad json", http.StatusBadRequest)
						return
					}
					seenRuntimeCombined = req.RuntimeData
					rdBytes, err := base64.StdEncoding.DecodeString(req.RuntimeData)
					if err != nil {
						http.Error(w, "bad b64", http.StatusBadRequest)
						return
					}
					lastReport = makeSyntheticAzureReport(rdBytes, policy)
					resp := map[string]string{
						"evidence":         base64.StdEncoding.EncodeToString(lastReport),
						"endorsed_tcb":     "0000000000000000",
						"uvm_endorsements": base64.StdEncoding.EncodeToString([]byte("cose")),
					}
					if len(tc.endorsements) > 0 {
						resp["endorsements"] = base64.StdEncoding.EncodeToString(tc.endorsements)
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(resp)
				case "/attest/maa":
					var req struct {
						MAAEndpoint string `json:"maa_endpoint"`
						RuntimeData string `json:"runtime_data"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						http.Error(w, "bad json", http.StatusBadRequest)
						return
					}
					seenMAA = req.MAAEndpoint
					seenRuntimeMAA = req.RuntimeData
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{
						"token": makeSyntheticMAAToken(lastReport, nil),
					})
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			svc, err := NewAzureSKRService(AzureSKRConfig{
				Endpoint:        srv.URL,
				MAAEndpoint:     tc.maaEndpoint,
				CCEPolicy:       policy,
				ProxyCADigest:   proxyCA,
				Bindings:        bindings,
				CertChain:       tc.certChain,
				IntermediateDER: tc.interDER,
				RootDER:         tc.rootDER,
			})
			if err != nil {
				t.Fatal(err)
			}

			b, err := svc.BuildBundle("azure-nonce-1")
			if err != nil {
				t.Fatalf("BuildBundle failed: %v", err)
			}
			if b.Version != 1 || b.Provider != "azure" || b.Nonce != "azure-nonce-1" {
				t.Fatalf("unexpected bundle header: %+v", b)
			}
			if seenMAA != tc.maaEndpoint {
				t.Fatalf("maa_endpoint = %q, want %q", seenMAA, tc.maaEndpoint)
			}
			if seenRuntimeCombined == "" || seenRuntimeCombined != seenRuntimeMAA || seenRuntimeCombined != b.RuntimeData {
				t.Fatalf("runtime_data mismatch between combined/maa/bundle")
			}
			rdBytes, err := base64.StdEncoding.DecodeString(b.RuntimeData)
			if err != nil {
				t.Fatal(err)
			}
			wantJSON := `{"nonce":"azure-nonce-1","proxy_ca_sha256":"` + strings.Repeat("a", 64) + `","settings_sha256":"` + strings.Repeat("b", 64) + `","vault_tls_spki_sha256":"` + strings.Repeat("c", 64) + `","ui_tls_spki_sha256":"` + strings.Repeat("d", 64) + `"}`
			if string(rdBytes) != wantJSON {
				t.Fatalf("runtimeData JSON = %s, want %s", rdBytes, wantJSON)
			}
			if b.CCEPolicy != base64.StdEncoding.EncodeToString(policy) {
				t.Fatalf("ccePolicy mismatch")
			}
			if b.Certificates.Leaf != base64.StdEncoding.EncodeToString(chain.leafDER) ||
				b.Certificates.Intermediate != base64.StdEncoding.EncodeToString(chain.interDER) ||
				b.Certificates.Root != base64.StdEncoding.EncodeToString(chain.rootDER) {
				t.Fatalf("certificate chain mismatch")
			}
			if b.MAAToken == "" {
				t.Fatal("missing maaToken")
			}
		})
	}
}

func TestAzureSKRServiceFailClosedBindingsAndNonce(t *testing.T) {
	policy := []byte("policy\n")
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer srv.Close()

	caOK, bOK := validAzureBindings()
	svc, err := NewAzureSKRService(AzureSKRConfig{
		Endpoint:      srv.URL,
		MAAEndpoint:   "sharedeus.eus.attest.azure.net",
		CCEPolicy:     policy,
		ProxyCADigest: caOK,
		Bindings:      bOK,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildBundle("bad nonce"); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce, got %v", err)
	}

	cases := []struct {
		name string
		ca   func() string
		b    HostedBindings
	}{
		{"missing proxy_ca_sha256", nil, bOK},
		{"uppercase proxy_ca_sha256", func() string { return strings.Repeat("A", 64) }, bOK},
		{"missing settings_sha256", caOK, HostedBindings{VaultTLSSPKI: bOK.VaultTLSSPKI, UITLSSPKI: bOK.UITLSSPKI}},
		{"missing vault_tls_spki_sha256", caOK, HostedBindings{SettingsSHA256: bOK.SettingsSHA256, UITLSSPKI: bOK.UITLSSPKI}},
		{"missing ui_tls_spki_sha256", caOK, HostedBindings{SettingsSHA256: bOK.SettingsSHA256, VaultTLSSPKI: bOK.VaultTLSSPKI}},
		{"erroring vault SPKI", caOK, HostedBindings{SettingsSHA256: bOK.SettingsSHA256, VaultTLSSPKI: func() (string, error) { return "", errors.New("boom") }, UITLSSPKI: bOK.UITLSSPKI}},
		{"invalid ui SPKI", caOK, HostedBindings{SettingsSHA256: bOK.SettingsSHA256, VaultTLSSPKI: bOK.VaultTLSSPKI, UITLSSPKI: func() (string, error) { return "short", nil }}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewAzureSKRService(AzureSKRConfig{
				Endpoint:      srv.URL,
				MAAEndpoint:   "sharedeus.eus.attest.azure.net",
				CCEPolicy:     policy,
				ProxyCADigest: tc.ca,
				Bindings:      tc.b,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.BuildBundle("n1"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("expected ErrUnavailable for %s, got %v", tc.name, err)
			}
		})
	}
	if called {
		t.Fatal("sidecar must not be called when nonce or bindings fail closed")
	}
}

func TestAzureSKRServiceFailClosedSidecarResponses(t *testing.T) {
	chain := makeAzureTestChain(t)
	otherChain := makeAzureTestChain(t)
	policy := []byte("policy\n")
	proxyCA, bindings := validAzureBindings()

	tests := []struct {
		name      string
		handler   func(w http.ResponseWriter, r *http.Request, rdBytes []byte, lastReport *[]byte)
		certChain func() (leaf, intermediate, root []byte, err error)
	}{
		{
			name: "combined HTTP 500 does not leak body",
			handler: func(w http.ResponseWriter, r *http.Request, _ []byte, _ *[]byte) {
				http.Error(w, "internal-secret-body", http.StatusInternalServerError)
			},
		},
		{
			name: "combined redirect refused",
			handler: func(w http.ResponseWriter, r *http.Request, _ []byte, _ *[]byte) {
				http.Redirect(w, r, "http://127.0.0.1:1/evil", http.StatusFound)
			},
		},
		{
			name: "combined oversized body",
			handler: func(w http.ResponseWriter, _ *http.Request, _ []byte, _ *[]byte) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"evidence":"` + strings.Repeat("A", MaxSKRResponseSize) + `"}`))
			},
		},
		{
			name: "combined duplicate JSON keys",
			handler: func(w http.ResponseWriter, _ *http.Request, _ []byte, _ *[]byte) {
				_, _ = w.Write([]byte(`{"evidence":"AA==","evidence":"BB=="}`))
			},
		},
		{
			name: "combined trailing JSON token",
			handler: func(w http.ResponseWriter, _ *http.Request, _ []byte, _ *[]byte) {
				_, _ = w.Write([]byte(`{"evidence":"AA=="}{}`))
			},
		},
		{
			name: "combined wrong report length",
			handler: func(w http.ResponseWriter, _ *http.Request, _ []byte, _ *[]byte) {
				_ = json.NewEncoder(w).Encode(map[string]string{
					"evidence":     base64.StdEncoding.EncodeToString([]byte("short")),
					"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
				})
			},
		},
		{
			name: "combined wrong REPORT_DATA digest",
			handler: func(w http.ResponseWriter, _ *http.Request, _ []byte, _ *[]byte) {
				rep := makeSyntheticAzureReport([]byte("other-runtime-data"), policy)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"evidence":     base64.StdEncoding.EncodeToString(rep),
					"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
				})
			},
		},
		{
			name: "combined non-zero REPORT_DATA tail",
			handler: func(w http.ResponseWriter, _ *http.Request, rdBytes []byte, _ *[]byte) {
				rep := makeSyntheticAzureReport(rdBytes, policy)
				rep[snpReportDataOffset+32] = 0x01
				_ = json.NewEncoder(w).Encode(map[string]string{
					"evidence":     base64.StdEncoding.EncodeToString(rep),
					"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
				})
			},
		},
		{
			name: "combined wrong HOST_DATA",
			handler: func(w http.ResponseWriter, _ *http.Request, rdBytes []byte, _ *[]byte) {
				rep := makeSyntheticAzureReport(rdBytes, []byte("other-policy"))
				_ = json.NewEncoder(w).Encode(map[string]string{
					"evidence":     base64.StdEncoding.EncodeToString(rep),
					"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
				})
			},
		},
		{
			name: "malformed endorsements does not fall back to CertChain",
			certChain: func() ([]byte, []byte, []byte, error) {
				return chain.leafDER, chain.interDER, chain.rootDER, nil
			},
			handler: func(w http.ResponseWriter, _ *http.Request, rdBytes []byte, _ *[]byte) {
				rep := makeSyntheticAzureReport(rdBytes, policy)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"evidence":     base64.StdEncoding.EncodeToString(rep),
					"endorsements": base64.StdEncoding.EncodeToString([]byte("not-a-cert-chain")),
				})
			},
		},
		{
			name: "null endorsements fails closed without falling back to CertChain",
			certChain: func() ([]byte, []byte, []byte, error) {
				t.Error("CertChain must not be called when endorsements is JSON null")
				return chain.leafDER, chain.interDER, chain.rootDER, nil
			},
			handler: func(w http.ResponseWriter, _ *http.Request, rdBytes []byte, _ *[]byte) {
				rep := makeSyntheticAzureReport(rdBytes, policy)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"evidence":     base64.StdEncoding.EncodeToString(rep),
					"endorsements": nil,
				})
			},
		},
		{
			name: "broken certificate chain signature",
			handler: func(w http.ResponseWriter, _ *http.Request, rdBytes []byte, _ *[]byte) {
				rep := makeSyntheticAzureReport(rdBytes, policy)
				bad := azureTestChain{
					leafDER:  otherChain.leafDER,
					leafPEM:  otherChain.leafPEM,
					interDER: chain.interDER,
					interPEM: chain.interPEM,
					rootDER:  chain.rootDER,
					rootPEM:  chain.rootPEM,
				}
				_ = json.NewEncoder(w).Encode(map[string]string{
					"evidence":     base64.StdEncoding.EncodeToString(rep),
					"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(bad, false)),
				})
			},
		},
		{
			name: "missing endorsements without CertChain",
			handler: func(w http.ResponseWriter, _ *http.Request, rdBytes []byte, _ *[]byte) {
				rep := makeSyntheticAzureReport(rdBytes, policy)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"evidence": base64.StdEncoding.EncodeToString(rep),
				})
			},
		},
		{
			name: "maa HTTP 403",
			handler: func(w http.ResponseWriter, r *http.Request, rdBytes []byte, lastReport *[]byte) {
				if r.URL.Path == "/attest/combined" {
					*lastReport = makeSyntheticAzureReport(rdBytes, policy)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"evidence":     base64.StdEncoding.EncodeToString(*lastReport),
						"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
					})
					return
				}
				http.Error(w, "denied", http.StatusForbidden)
			},
		},
		{
			name: "maa missing token",
			handler: func(w http.ResponseWriter, r *http.Request, rdBytes []byte, lastReport *[]byte) {
				if r.URL.Path == "/attest/combined" {
					*lastReport = makeSyntheticAzureReport(rdBytes, policy)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"evidence":     base64.StdEncoding.EncodeToString(*lastReport),
						"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
					})
					return
				}
				_, _ = w.Write([]byte(`{}`))
			},
		},
		{
			name: "maa malformed JWS",
			handler: func(w http.ResponseWriter, r *http.Request, rdBytes []byte, lastReport *[]byte) {
				if r.URL.Path == "/attest/combined" {
					*lastReport = makeSyntheticAzureReport(rdBytes, policy)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"evidence":     base64.StdEncoding.EncodeToString(*lastReport),
						"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"token": "not-a-jwt"})
			},
		},
		{
			name: "maa mismatched reportdata",
			handler: func(w http.ResponseWriter, r *http.Request, rdBytes []byte, lastReport *[]byte) {
				if r.URL.Path == "/attest/combined" {
					*lastReport = makeSyntheticAzureReport(rdBytes, policy)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"evidence":     base64.StdEncoding.EncodeToString(*lastReport),
						"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{
					"token": makeSyntheticMAAToken(*lastReport, map[string]any{
						"x-ms-sevsnpvm-reportdata": strings.Repeat("0", 128),
					}),
				})
			},
		},
		{
			name: "maa mismatched reportid",
			handler: func(w http.ResponseWriter, r *http.Request, rdBytes []byte, lastReport *[]byte) {
				if r.URL.Path == "/attest/combined" {
					*lastReport = makeSyntheticAzureReport(rdBytes, policy)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"evidence":     base64.StdEncoding.EncodeToString(*lastReport),
						"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{
					"token": makeSyntheticMAAToken(*lastReport, map[string]any{
						"x-ms-sevsnpvm-reportid": strings.Repeat("f", 64),
					}),
				})
			},
		},
		{
			name: "maa mismatched hostdata",
			handler: func(w http.ResponseWriter, r *http.Request, rdBytes []byte, lastReport *[]byte) {
				if r.URL.Path == "/attest/combined" {
					*lastReport = makeSyntheticAzureReport(rdBytes, policy)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"evidence":     base64.StdEncoding.EncodeToString(*lastReport),
						"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{
					"token": makeSyntheticMAAToken(*lastReport, map[string]any{
						"x-ms-sevsnpvm-hostdata": strings.Repeat("f", 64),
					}),
				})
			},
		},
		{
			name: "maa mismatched launchmeasurement",
			handler: func(w http.ResponseWriter, r *http.Request, rdBytes []byte, lastReport *[]byte) {
				if r.URL.Path == "/attest/combined" {
					*lastReport = makeSyntheticAzureReport(rdBytes, policy)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"evidence":     base64.StdEncoding.EncodeToString(*lastReport),
						"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{
					"token": makeSyntheticMAAToken(*lastReport, map[string]any{
						"x-ms-sevsnpvm-launchmeasurement": strings.Repeat("f", 96),
					}),
				})
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var lastReport []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					RuntimeData string `json:"runtime_data"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				rdBytes, _ := base64.StdEncoding.DecodeString(req.RuntimeData)
				tc.handler(w, r, rdBytes, &lastReport)
			}))
			defer srv.Close()

			svc, err := NewAzureSKRService(AzureSKRConfig{
				Endpoint:      srv.URL,
				MAAEndpoint:   "sharedeus.eus.attest.azure.net",
				CCEPolicy:     policy,
				ProxyCADigest: proxyCA,
				Bindings:      bindings,
				CertChain:     tc.certChain,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = svc.BuildBundle("nonce-fail")
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("expected ErrUnavailable for %s, got %v", tc.name, err)
			}
			if strings.Contains(err.Error(), "internal-secret-body") {
				t.Fatalf("error leaked raw sidecar response body: %v", err)
			}
		})
	}
}

func TestAzureSKRServiceBusyLock(t *testing.T) {
	chain := makeAzureTestChain(t)
	policy := []byte("policy\n")
	proxyCA, bindings := validAzureBindings()
	started := make(chan struct{})
	release := make(chan struct{})
	var lastReport []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RuntimeData string `json:"runtime_data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		rdBytes, _ := base64.StdEncoding.DecodeString(req.RuntimeData)
		if r.URL.Path == "/attest/combined" {
			close(started)
			<-release
			lastReport = makeSyntheticAzureReport(rdBytes, policy)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"evidence":     base64.StdEncoding.EncodeToString(lastReport),
				"endorsements": base64.StdEncoding.EncodeToString(makeTHIMEndorsements(chain, false)),
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"token": makeSyntheticMAAToken(lastReport, nil),
		})
	}))
	defer srv.Close()

	svc, err := NewAzureSKRService(AzureSKRConfig{
		Endpoint:      srv.URL,
		MAAEndpoint:   "sharedeus.eus.attest.azure.net",
		CCEPolicy:     policy,
		ProxyCADigest: proxyCA,
		Bindings:      bindings,
	})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := svc.BuildBundle("first")
		done <- err
	}()
	<-started
	if _, err := svc.BuildBundle("second"); !errors.Is(err, ErrBusy) {
		close(release)
		t.Fatalf("expected ErrBusy, got %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first BuildBundle failed: %v", err)
	}
}

func TestLoadCCEPolicyBase64File(t *testing.T) {
	dir := t.TempDir()
	want := []byte("package agent_policy\nallow := true\n")
	okPath := filepath.Join(dir, "security-policy-base64")
	badPath := filepath.Join(dir, "bad")
	emptyPath := filepath.Join(dir, "empty")
	if err := os.WriteFile(okPath, []byte(base64.StdEncoding.EncodeToString(want)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyPath, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCCEPolicyBase64File(okPath)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("LoadCCEPolicyBase64File got %q err=%v", got, err)
	}
	if _, err := LoadCCEPolicyBase64File(badPath); err == nil {
		t.Fatal("expected error for invalid base64 policy")
	}
	if _, err := LoadCCEPolicyBase64File(emptyPath); err == nil {
		t.Fatal("expected error for empty policy file")
	}

	// Symlink to a regular file is allowed.
	linkToRegular := filepath.Join(dir, "link-regular")
	if err := os.Symlink(okPath, linkToRegular); err != nil {
		t.Fatal(err)
	}
	got, err = LoadCCEPolicyBase64File(linkToRegular)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("symlink to regular policy file failed: got %q err=%v", got, err)
	}

	// Directory, FIFO, and symlink to FIFO must fail closed without blocking.
	if _, err := LoadCCEPolicyBase64File(dir); err == nil {
		t.Fatal("expected error for directory policy path")
	}
	fifoPath := filepath.Join(dir, "policy.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCCEPolicyBase64File(fifoPath); err == nil {
		t.Fatal("expected error for FIFO policy path")
	}
	linkToFIFO := filepath.Join(dir, "link-fifo")
	if err := os.Symlink(fifoPath, linkToFIFO); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCCEPolicyBase64File(linkToFIFO); err == nil {
		t.Fatal("expected error for symlink-to-FIFO policy path")
	}

	// MaxCCEPolicySize leaves headroom inside MaxBundleSize for report, certs, MAA token, and JSON.
	if encoded := base64.StdEncoding.EncodedLen(MaxCCEPolicySize); encoded+32*1024 > MaxBundleSize {
		t.Fatalf("MaxCCEPolicySize (%d -> %d base64) leaves insufficient headroom in MaxBundleSize (%d)", MaxCCEPolicySize, encoded, MaxBundleSize)
	}
}

func TestDecodeAllPEMCertsStrict(t *testing.T) {
	chain := makeAzureTestChain(t)
	validConcat := append(append(bytes.Clone(chain.leafPEM), chain.interPEM...), chain.rootPEM...)
	if ders, err := decodeAllPEMCerts(validConcat); err != nil || len(ders) != 3 {
		t.Fatalf("valid concat PEM failed: len=%d err=%v", len(ders), err)
	}
	crlf := bytes.ReplaceAll(validConcat, []byte("\n"), []byte("\r\n"))
	if ders, err := decodeAllPEMCerts(crlf); err != nil || len(ders) != 3 {
		t.Fatalf("valid CRLF PEM failed: len=%d err=%v", len(ders), err)
	}

	withHeader := pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"X-Extra": "nope"},
		Bytes:   chain.leafDER,
	})
	for name, bad := range map[string][]byte{
		"leading preamble":      append([]byte("preamble\n"), validConcat...),
		"interstitial garbage":  append(append(bytes.Clone(chain.leafPEM), []byte("noise\n")...), append(bytes.Clone(chain.interPEM), chain.rootPEM...)...),
		"trailing garbage":      append(bytes.Clone(validConcat), []byte("tail\n")...),
		"garbage on BEGIN line": append([]byte("-----BEGIN CERTIFICATE-----junk\n"), validConcat...),
		"non-empty PEM headers": append(append(bytes.Clone(withHeader), chain.interPEM...), chain.rootPEM...),
	} {
		if _, err := decodeAllPEMCerts(bad); err == nil {
			t.Errorf("expected error for %s", name)
		}
	}
}

func TestDecodeJSONStringFieldRejectsNonStrings(t *testing.T) {
	for name, raw := range map[string]json.RawMessage{
		"null":   json.RawMessage(`null`),
		"number": json.RawMessage(`123`),
		"bool":   json.RawMessage(`true`),
		"array":  json.RawMessage(`["a"]`),
		"object": json.RawMessage(`{"a":"b"}`),
	} {
		if _, _, err := decodeJSONStringField(map[string]json.RawMessage{"endorsements": raw}, "endorsements"); err == nil {
			t.Errorf("expected error for %s", name)
		}
	}
	val, ok, err := decodeJSONStringField(map[string]json.RawMessage{"endorsements": json.RawMessage(`"ok"`)}, "endorsements")
	if err != nil || !ok || val != "ok" {
		t.Fatalf("valid string failed: val=%q ok=%v err=%v", val, ok, err)
	}
}

func TestLoopbackDialContextGuard(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	client := defaultSKRHTTPClient()
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || tr.DialContext == nil {
		t.Fatal("defaultSKRHTTPClient must configure *http.Transport with nil Proxy and non-nil DialContext")
	}

	for name, ips := range map[string][]netip.Addr{
		"external IPv4":      {netip.MustParseAddr("169.254.169.254")},
		"private IPv4":       {netip.MustParseAddr("10.0.0.5")},
		"mixed loopback+ext": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.5")},
		"external IPv6":      {netip.MustParseAddr("2001:db8::1")},
		"zoned loopback":     {netip.MustParseAddr("::1%lo")},
	} {
		dialFn := newLoopbackDialContext(func(context.Context, string) ([]netip.Addr, error) {
			return ips, nil
		}, dialer)
		if conn, err := dialFn(context.Background(), "tcp", "localhost:"+port); err == nil {
			_ = conn.Close()
			t.Errorf("expected loopback guard rejection for %s", name)
		}
	}

	// Literal non-loopback address fails closed without invoking lookup.
	dialFn := newLoopbackDialContext(func(context.Context, string) ([]netip.Addr, error) {
		t.Error("lookup must not be called for literal IP")
		return nil, nil
	}, dialer)
	if conn, err := dialFn(context.Background(), "tcp", "169.254.169.254:8080"); err == nil {
		_ = conn.Close()
		t.Fatal("expected rejection for literal non-loopback IP")
	}

	// Dual-stack loopback resolution dials the listening 127.0.0.1 endpoint.
	okDial := newLoopbackDialContext(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
	}, dialer)
	conn, err := okDial(context.Background(), "tcp", "localhost:"+port)
	if err != nil {
		t.Fatalf("expected loopback dial to succeed, got %v", err)
	}
	_ = conn.Close()
}
