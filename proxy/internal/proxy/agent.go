package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	routegate "github.com/dsfaccini/scro/proxy/internal/route"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// AgentCredentials returns the X-Scro-Agent-Credentials header value for tok:
// sorted, unique "gate:id" entries joined by "," for every stored credential of
// tok that carries a gate, or carries ask rules routed to the generic "route"
// gate.
func AgentCredentials(tok store.Token, creds []store.Credential) string {
	var entries []string
	for _, c := range presets.TokenCredentials(tok, creds) {
		switch {
		case c.Gate != "":
			entries = append(entries, c.Gate+":"+c.ID)
		case len(c.Ask) > 0:
			entries = append(entries, routegate.Gate+":"+c.ID)
		}
	}
	return strings.Join(sortedUnique(entries), ",")
}

// AgentSignature returns the X-Scro-Signature value of docs/formats.md
// "Agent signature": HMAC-SHA256 under a key derived from the seam secret,
// over the agent id, agent address, gated credentials, timestamp, method,
// path-and-query and body SHA-256 (message label egress-broker/v3/agent).
// A call from an ephemeral token signs its
// instance id too, under the label scro/v1/agent-instance, so a gate that
// cannot tell instances apart refuses the call.
func AgentSignature(seamSecret, agentID, instanceID, agentAddr, agentCreds, timestamp, method, pathAndQuery string, body []byte) string {
	k := hmac.New(sha256.New, []byte(seamSecret))
	// egress-broker/v1/agent-key and egress-broker/v3/agent are signed domain labels kept across the scro rename.
	k.Write([]byte("egress-broker/v1/agent-key"))
	bodySum := sha256.Sum256(body)
	m := hmac.New(sha256.New, k.Sum(nil))
	head := "egress-broker/v3/agent\n" + agentID
	if instanceID != "" {
		head = "scro/v1/agent-instance\n" + agentID + "\n" + instanceID
	}
	m.Write([]byte(head + "\n" + agentAddr + "\n" + agentCreds + "\n" + timestamp + "\n" + method + "\n" + pathAndQuery + "\n" + hex.EncodeToString(bodySum[:])))
	return hex.EncodeToString(m.Sum(nil))
}

func randomID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
