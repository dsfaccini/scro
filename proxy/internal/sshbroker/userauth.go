// Package sshbroker signs SSH logins with vaulted keys. It serves
// https://ssh.scro.agent: a machine's SSH agent sends the bytes an SSH client
// wants signed, and the broker signs them only when they are a login to a
// server it verified, and only after a passkey assertion it checked itself
// covers that login (docs/design/ssh-keys.md).
package sshbroker

import (
	"bytes"
	"errors"

	"github.com/dsfaccini/scro/proxy/internal/sshkey"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	msgUserauthRequest = 50
	serviceConnection  = "ssh-connection"
	methodHostbound    = "publickey-hostbound-v00@openssh.com"
	methodPublicKey    = "publickey"

	// MaxSignData bounds the bytes of one login to sign.
	MaxSignData = 16 << 10
	// MaxSessionBinds bounds the hops one agent connection names.
	MaxSessionBinds = 4

	// The ssh-agent flags of an RSA signature request.
	flagRSASHA256 = 0x02
	flagRSASHA512 = 0x04
)

// userauth is the data an SSH client signs to log in (RFC 4252 section 7).
type userauth struct {
	SessionID []byte
	User      string
	Method    string
	// SigAlg is the signature algorithm the client names.
	SigAlg  string
	KeyBlob []byte
	// HostKey is the server's host key, which only the host-bound method names.
	HostKey []byte
}

// parseUserauth reads the whole of data as one public key login, and refuses
// anything else an agent could be asked to sign.
func parseUserauth(data []byte) (userauth, error) {
	if len(data) > MaxSignData {
		return userauth{}, errors.New("the data to sign is too long for an SSH login")
	}
	r := sshkey.NewReader(data)
	var u userauth
	u.SessionID = bytes.Clone(r.String())
	kind := r.Byte()
	u.User = string(r.String())
	service := string(r.String())
	u.Method = string(r.String())
	hasSignature := r.Bool()
	u.SigAlg = string(r.String())
	u.KeyBlob = bytes.Clone(r.String())
	if u.Method == methodHostbound {
		u.HostKey = bytes.Clone(r.String())
	}
	if err := r.Done(); err != nil {
		return userauth{}, errors.New("the data to sign is not an SSH login")
	}
	switch {
	case kind != msgUserauthRequest, service != serviceConnection, !hasSignature, len(u.SessionID) == 0:
		return userauth{}, errors.New("the data to sign is not an SSH login")
	case u.Method != methodHostbound && u.Method != methodPublicKey:
		return userauth{}, errors.New("the login does not use public key authentication")
	}
	if err := store.ValidateSSHUser(u.User); err != nil {
		return userauth{}, err
	}
	return u, nil
}

// signatureAlgorithm picks the algorithm to sign with: the one the login
// names, which the server checks the signature against. An RSA login that
// names ssh-rsa means SHA-1, which scro never signs.
func signatureAlgorithm(key *sshkey.PublicKey, named string, flags uint32) (string, error) {
	if key.Algorithm() != sshkey.AlgRSA {
		if named != key.Algorithm() {
			return "", errors.New("the login names another signature algorithm than its key")
		}
		return named, nil
	}
	want := map[uint32]string{flagRSASHA512: sshkey.SigRSASHA512, flagRSASHA256: sshkey.SigRSASHA256}[flags&(flagRSASHA256|flagRSASHA512)]
	if named != sshkey.SigRSASHA512 && named != sshkey.SigRSASHA256 || want != "" && want != named {
		return "", errors.New("scro signs RSA logins with rsa-sha2-512 or rsa-sha2-256 only; update the SSH client or the server")
	}
	return named, nil
}

// SessionBind is one session-bind@openssh.com message: the server's host key
// signed the session id of a connection the SSH client opened.
type SessionBind struct {
	HostKey    []byte `json:"host_key"`
	SessionID  []byte `json:"session_id"`
	Signature  []byte `json:"signature"`
	Forwarding bool   `json:"is_forwarding"`
}

// binding is what the verified hops of an agent connection say of a login.
type binding struct {
	// hostKey is the server's host key, nil when no hop names it.
	hostKey []byte
	// forwarded is set when the login came through a forwarded agent.
	forwarded bool
}

// checkBinds verifies every hop's host key signature and that the last hop is
// the login's own session. Any hop opened for forwarding marks the login
// forwarded.
func checkBinds(binds []SessionBind, u userauth) (binding, error) {
	if len(binds) > MaxSessionBinds {
		return binding{}, errors.New("the login passed through too many forwarded hops")
	}
	var b binding
	for i, bind := range binds {
		if err := sshkey.VerifyHostSignature(bind.HostKey, bind.SessionID, bind.Signature); err != nil {
			return binding{}, errors.New("the server's host key did not sign this session")
		}
		if bind.Forwarding {
			b.forwarded = true
		} else if i != len(binds)-1 {
			return binding{}, errors.New("the SSH session is bound twice")
		}
	}
	if len(binds) > 0 {
		last := binds[len(binds)-1]
		if last.Forwarding || !bytes.Equal(last.SessionID, u.SessionID) {
			return binding{}, errors.New("the login is not for the bound SSH session")
		}
		b.hostKey = last.HostKey
	}
	if u.Method == methodHostbound {
		if b.hostKey == nil {
			return binding{}, errors.New("the SSH client did not bind the session to its server; scro needs OpenSSH 8.9 or later")
		}
		if !bytes.Equal(b.hostKey, u.HostKey) {
			return binding{}, errors.New("the login names another host key than the server's")
		}
	}
	return b, nil
}
