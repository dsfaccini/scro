package sshbroker

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// Approver is the passkey that made a verified assertion.
type Approver struct {
	CredentialID []byte
	// Phone is set for a scro app passkey, or one an enrolled iPhone is paired with.
	Phone bool
}

// Approvers checks assertions against the vault's own passkey list.
type Approvers interface {
	VerifyApproval(challenge []byte, assertion json.RawMessage) (Approver, error)
	// PhonePaired reports whether any passkey on the list is a phone's.
	PhonePaired() bool
}

// Fact is one line of the approval page. The broker writes every line and
// later checks that the person signed exactly these, so the gate process
// cannot show one login and get a signature for another.
type Fact struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Value string `json:"value"`
	Code  bool   `json:"code"`
}

// signedIntent holds the members of an approval's signed intent that name the login.
type signedIntent struct {
	Version    int    `json:"version"`
	Gate       string `json:"gate"`
	AgentID    string `json:"agentId"`
	InstanceID string `json:"instanceId"`
	Credential struct {
		ID string `json:"id"`
	} `json:"credential"`
	Request struct {
		Method        string `json:"method"`
		URL           string `json:"url"`
		SentURL       string `json:"sentUrl"`
		BodyHMAC      string `json:"bodyHmac"`
		BodyTruncated bool   `json:"bodyTruncated"`
	} `json:"request"`
	Actions []struct {
		Action              string `json:"action"`
		TargetID            string `json:"targetId"`
		TargetLabel         string `json:"targetLabel"`
		Environment         string `json:"environment"`
		RemoteUser          string `json:"remoteUser"`
		HostKeyFingerprint  string `json:"hostKeyFingerprint"`
		KeyAlgorithm        string `json:"keyAlgorithm"`
		ApproverRequirement string `json:"approverRequirement"`
		DataSHA256          string `json:"dataSha256"`
		RequestCommitment   string `json:"requestCommitment"`
	} `json:"actions"`
	Facts []Fact `json:"facts"`
}

// signedGrant is the grant scope the person signed with the approval.
type signedGrant struct {
	AgentID      string `json:"agentId"`
	GroupID      string `json:"groupId,omitempty"`
	Action       string `json:"action"`
	TargetID     string `json:"targetId"`
	RemoteUser   string `json:"remoteUser"`
	CredentialID string `json:"credentialId"`
	Limit        struct {
		Minutes int `json:"minutes"`
		Uses    int `json:"uses"`
	} `json:"limit"`
}

var errProof = errors.New("the approval does not prove that the person approved this login")

// signedNames are the members the broker reads in signed text.
var signedNames = []string{
	"version", "gate", "agentId", "instanceId", "credential", "id", "request", "method", "url", "sentUrl", "bodyHmac", "bodyTruncated",
	"actions", "action", "targetId", "targetLabel", "environment", "remoteUser", "hostKeyFingerprint", "keyAlgorithm", "approverRequirement", "dataSha256", "requestCommitment",
	"facts", "key", "label", "value", "code", "groupId", "credentialId", "limit", "minutes", "uses",
}

// oneReading reports whether text says the same to every reader: it is its
// own RFC 8785 encoding, so no member repeats, and no member's name is one of
// signedNames in other letters. encoding/json takes "Facts" or "fact\u017f"
// for facts, and the vault page, which shows the person the text, does not.
func oneReading(text string) bool {
	canon, err := webauthn.CanonicalObject([]byte(text))
	return err == nil && string(canon) == text && exactNames([]byte(text))
}

func exactNames(raw json.RawMessage) bool {
	switch raw[0] {
	case '{':
		var members map[string]json.RawMessage
		if json.Unmarshal(raw, &members) != nil {
			return false
		}
		for name, v := range members {
			if slices.ContainsFunc(signedNames, func(known string) bool { return name != known && strings.EqualFold(name, known) }) || !exactNames(v) {
				return false
			}
		}
	case '[':
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return false
		}
		return !slices.ContainsFunc(items, func(v json.RawMessage) bool { return !exactNames(v) })
	}
	return true
}

// checkIntent checks that the signed intent is this login, line for line.
func (l login) checkIntent(text string) error {
	if !oneReading(text) {
		return errProof
	}
	var in signedIntent
	if err := json.Unmarshal([]byte(text), &in); err != nil {
		return errProof
	}
	if in.Version != 3 || in.Gate != store.SSHGate || in.AgentID != l.scope.agentID || in.InstanceID != l.caller.InstanceID ||
		in.Credential.ID != l.scope.credentialID || in.Request.Method != "POST" || in.Request.URL != SignURL || in.Request.SentURL != SignURL ||
		in.Request.BodyHMAC != l.bodyHMAC || in.Request.BodyTruncated || len(in.Actions) != 1 || !slices.Equal(in.Facts, l.facts) {
		return errProof
	}
	a := in.Actions[0]
	env := "unknown"
	if l.target != nil {
		env = l.target.Env
	}
	if a.Action != l.action || a.TargetID != l.targetID() || a.TargetLabel != l.label() || a.Environment != env ||
		a.RemoteUser != l.scope.remoteUser || a.HostKeyFingerprint != l.hostKeyFingerprint ||
		a.KeyAlgorithm != l.key.Algorithm() || a.ApproverRequirement != l.requirement ||
		a.DataSHA256 != l.dataSHA256 || a.RequestCommitment != l.commitment {
		return errProof
	}
	return nil
}

// checkGrant reads the signed grant, nil for an approval of this login alone.
func (l login) checkGrant(text string) (*signedGrant, error) {
	if text == "null" {
		return nil, nil
	}
	if l.action != ActionConnect || !l.scope.hostBound || !oneReading(text) {
		return nil, errProof
	}
	var g signedGrant
	d := json.NewDecoder(bytes.NewReader([]byte(text)))
	d.DisallowUnknownFields()
	if err := d.Decode(&g); err != nil {
		return nil, errProof
	}
	if g.Action != ActionConnect || g.AgentID != l.scope.agentID || g.GroupID != "" && g.GroupID != l.scope.groupID ||
		g.TargetID != l.scope.targetID || g.RemoteUser != l.scope.remoteUser || g.CredentialID != l.scope.credentialID ||
		g.Limit.Minutes < 1 || g.Limit.Minutes > maxGrantMinutes || g.Limit.Uses < 1 || g.Limit.Uses > maxGrantUses {
		return nil, errProof
	}
	return &g, nil
}

// approvalChallenge is the D50 challenge of an approval: both texts with
// their lengths, then the nonce (docs/vault-relay.md §3).
func approvalChallenge(intent, grantText string, nonce [32]byte) []byte {
	h := sha256.New()
	for _, text := range []string{intent, grantText} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(text)))
		h.Write(n[:])
		h.Write([]byte(text))
	}
	h.Write(nonce[:])
	return h.Sum(nil)
}

// checkApprover applies an approver requirement to the passkey that signed.
func checkApprover(requirement string, a Approver, phonePaired bool) error {
	switch requirement {
	case store.ApproverAnyPasskey:
		return nil
	case store.ApproverIOSIfPaired:
		if a.Phone || !phonePaired {
			return nil
		}
	default:
		if a.Phone {
			return nil
		}
	}
	return errors.New("this login needs an approval in the scro app on the phone")
}

// verify checks proof against the login that waited and returns any grant the
// person signed with it, without installing it in memory.
func (b *Broker) verify(l login, p pending, decision gate.ActionV1Decision) (*grant, error) {
	proof := decision.Proof
	if err := l.checkIntent(proof.IntentText); err != nil {
		return nil, err
	}
	signed, err := l.checkGrant(proof.GrantText)
	if err != nil {
		return nil, err
	}
	approver, err := b.o.Approvers.VerifyApproval(approvalChallenge(proof.IntentText, proof.GrantText, p.nonce), proof.Assertion)
	if err != nil {
		return nil, errProof
	}
	effectiveReq := l.requirement
	if b.o.ApproverFloor != "" {
		effectiveReq = store.StricterApprover(effectiveReq, b.o.ApproverFloor)
	}
	if err := checkApprover(effectiveReq, approver, b.o.Approvers.PhonePaired()); err != nil {
		return nil, err
	}
	if signed == nil {
		return nil, nil
	}
	ends := b.o.WindowEndsAt()
	if until := b.o.Now().Add(time.Duration(signed.Limit.Minutes) * time.Minute); ends.IsZero() || until.Before(ends) {
		ends = until
	}
	// Wall-clock time: the monotonic clock can stop while the host sleeps.
	ends = ends.Round(0)
	scope := l.scope
	scope.groupID = signed.GroupID
	// This login is the grant's first use.
	g := grant{scope: scope, expiresAt: ends, remaining: signed.Limit.Uses - 1}
	return &g, nil
}
