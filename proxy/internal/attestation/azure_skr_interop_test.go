package attestation

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// TestAzureSKRInteropEmit is invoked by gate/apps/cli/src/attestation/azure-interop.test.ts
// to verify that Go-emitted Azure attestation bundles parse and validate cleanly
// against gate/apps/cli/src/attestation/schema.ts and the CLI verifier.
func TestAzureSKRInteropEmit(t *testing.T) {
	cfgPath := os.Getenv("SCRO_AZURE_SKR_INTEROP_CFG")
	if cfgPath == "" {
		t.Skip("SCRO_AZURE_SKR_INTEROP_CFG unset")
	}
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Endpoint        string `json:"endpoint"`
		MAAEndpoint     string `json:"maaEndpoint"`
		CCEPolicyBase64 string `json:"ccePolicyBase64"`
		Nonce           string `json:"nonce"`
		ProxyCASHA256   string `json:"proxyCaSha256"`
		SettingsSHA256  string `json:"settingsSha256"`
		VaultTLSSPKI    string `json:"vaultTlsSpki"`
		UITLSSPKI       string `json:"uiTlsSpki"`
		OutPath         string `json:"outPath"`
	}
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		t.Fatal(err)
	}
	policy, err := base64.StdEncoding.DecodeString(cfg.CCEPolicyBase64)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewAzureSKRService(AzureSKRConfig{
		Endpoint:      cfg.Endpoint,
		MAAEndpoint:   cfg.MAAEndpoint,
		CCEPolicy:     policy,
		ProxyCADigest: func() string { return cfg.ProxyCASHA256 },
		Bindings: HostedBindings{
			SettingsSHA256: cfg.SettingsSHA256,
			VaultTLSSPKI:   func() (string, error) { return cfg.VaultTLSSPKI, nil },
			UITLSSPKI:      func() (string, error) { return cfg.UITLSSPKI, nil },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := svc.BuildBundle(cfg.Nonce)
	if err != nil {
		t.Fatalf("BuildBundle failed: %v", err)
	}
	out, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.OutPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
}
