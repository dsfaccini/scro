package admin

import (
	"slices"
	"testing"
)

// TestSealResultSkipsSetupNames: an intake entry under a name the setup lines
// set themselves, in any case, gets no placeholder line, which would undo
// that setting on the agent machine; nor does one under a name no
// placeholder may take (C204).
func TestSealResultSkipsSetupNames(t *testing.T) {
	t.Parallel()
	a := &credentialPutManyAction{
		Credentials: []putManyItem{{credentialFields: credentialFields{ID: "c", Placeholder: "scro-c"}}},
		Intake:      &putManyIntake{},
	}
	for i, name := range []string{"HTTPS_PROXY", "no_proxy", "SSL_CERT_FILE", "ssl_cert_dir", "requests_ca_bundle", "NODE_EXTRA_CA_CERTS", "Node_Use_Env_Proxy", "AWS_CA_BUNDLE",
		"git_ssl_no_verify", "path", "DYLD_INSERT_LIBRARIES", "GIT_CONFIG_GLOBAL", "OPENAI_API_KEY"} {
		a.Intake.Entries = append(a.Intake.Entries, intakeSeal{CredentialID: "c", Index: i, EnvName: name})
	}
	if _, setup := sealResult(a); !slices.Equal(setup, []string{"export OPENAI_API_KEY=scro-c"}) {
		t.Fatalf("setup = %q", setup)
	}
}
