package sigv4

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// TestMintGuardFile pins the mint guard's service models and markers to
// docs/testdata/aws_floor.json, which the gate's model script writes at its
// botocore pin: any difference fails.
func TestMintGuardFile(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/aws_floor.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Botocore  string `json:"botocore"`
		MintGuard struct {
			ServiceModels []string `json:"service_models"`
			Markers       []string `json:"markers"`
		} `json:"mint_guard"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.Botocore != "1.44.15" || !slices.Equal(MintGuardServiceModels, file.MintGuard.ServiceModels) || !slices.Equal(MintMarkers, file.MintGuard.Markers) {
		t.Fatalf("aws_floor.json at botocore %s: service models %q, markers %q; Go: %q, %q",
			file.Botocore, file.MintGuard.ServiceModels, file.MintGuard.Markers, MintGuardServiceModels, MintMarkers)
	}
	if slices.Contains(MintMarkers, "TokenValue") {
		t.Fatal("TokenValue is a marker (C31)")
	}
}

// The mint guard covers the IAM, STS and SSM rows and no other.
func TestMintGuarded(t *testing.T) {
	for host, want := range map[string]bool{
		"iam.amazonaws.com": true, "sts.amazonaws.com": true, "sts.eu-west-1.amazonaws.com": true, "ssm.us-east-1.amazonaws.com": true,
		"s3.amazonaws.com": false, "my-bucket.s3.us-east-1.amazonaws.com": false, "secretsmanager.us-east-1.amazonaws.com": false,
		"bedrock.us-east-1.amazonaws.com": false, "bedrock-runtime.us-east-1.amazonaws.com": false,
	} {
		row, ok := Lookup(host)
		if !ok || row.MintGuarded() != want {
			t.Errorf("%s: guarded %t, want %t", host, row.MintGuarded(), want)
		}
	}
}

func TestMintMarker(t *testing.T) {
	for _, m := range MintMarkers {
		for _, body := range []string{
			"<Credentials><" + m + ">v</" + m + "></Credentials>",
			"<" + m + "/>",
			"<" + m + ` xmlns="x">v</` + m + ">",
			"<" + m + "\n>v</" + m + ">",
			`{"Credentials":{"` + m + `":"v"}}`,
			`{"` + m + `" : "v"}`,
			// Quoted text in XML fails closed.
			`<Message>the "` + m + `" field</Message>`,
		} {
			if got := MintMarker([]byte(body)); got != m {
				t.Errorf("%q: %q, want %q", body, got, m)
			}
		}
	}
	for _, body := range []string{
		"",
		`{"Output":"{\"SessionToken\":\"v\"}"}`,
		"<SessionTokenExpiry>1</SessionTokenExpiry>",
		"a body that ends <SessionToken",
		`{"SessionTokens":"v","SessionToken_":1}`,
		"SessionToken SecretAccessKey without a tag or quotes",
		`{"SessionId":"s","StreamUrl":"wss://x","TokenValue":"t"}`,
		"<TokenValue>t</TokenValue>",
	} {
		if got := MintMarker([]byte(body)); got != "" {
			t.Errorf("%q: %q", body, got)
		}
	}
}
