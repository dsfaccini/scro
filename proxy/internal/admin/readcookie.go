package admin

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// ReadCookieName is the read cookie's name. The __Host- prefix makes the
	// browser keep it for the vault host alone, Secure and on every path.
	ReadCookieName = "__Host-scro-read"
	// ReadCookieLifetime is how long a read cookie lets its browser read:
	// 30 days from the tap that set it, as long as a push subscription lasts
	// without a visit (C272).
	ReadCookieLifetime = 30 * 24 * time.Hour
	// ReadCookieKeyFile holds the key that MACs every read cookie, in the
	// data directory, so a cookie outlives a restart of the proxy process.
	ReadCookieKeyFile = "read-cookie.key"
	// ReadCookieKeySize is the size of that key.
	ReadCookieKeySize = 32
)

// readCookieLabel starts every v2 read cookie's MAC message.
const (
	readCookieLabel   = "scro/v2/read-cookie\x00"
	readCookieV3Label = devices.DomainReadCookieV3 + "\x00"
)

// LoadOrCreateReadCookieKey reads the read cookie key from dir, or writes a
// new one there with mode 0600. A key readable by group or others, or of the
// wrong size, stops startup, as a loose ca.key does (D33).
func LoadOrCreateReadCookieKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, ReadCookieKeyFile)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		key := make([]byte, ReadCookieKeySize)
		rand.Read(key)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		_, err = f.Write(key)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(path)
			return nil, err
		}
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", ReadCookieKeyFile)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s has mode %o; want 0600", ReadCookieKeyFile, info.Mode().Perm())
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(key) != ReadCookieKeySize {
		return nil, fmt.Errorf("%s holds %d bytes; want %d", ReadCookieKeyFile, len(key), ReadCookieKeySize)
	}
	return key, nil
}

// readCookieMAC binds a read cookie to the passkey's identity and public key
// so replacing a passkey record cannot carry an old cookie over to another key.
func (h *Handler) readCookieMAC(passkey store.Passkey, endsAt int64) []byte {
	m := hmac.New(sha256.New, h.o.ReadCookieKey)
	m.Write([]byte(readCookieLabel))
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(endsAt)))
	m.Write(passkey.CredentialID)
	keyHash := sha256.Sum256(passkey.PublicKey)
	m.Write(keyHash[:])
	return m.Sum(nil)
}

// listed reports whether a passkey with id is on the passkey list, and not
// removed while locked.
func (h *Handler) listed(id []byte) (store.Passkey, bool) {
	st := h.o.Store.Snapshot()
	if len(id) > 0 && !st.RemovedWhileLocked(id) {
		i := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, id) })
		if i >= 0 {
			return st.Passkeys[i], true
		}
	}
	return store.Passkey{}, false
}

// readCookieV3MAC binds a v3 read cookie to ends_at_s, enforcement_generation,
// device_revocation_version, global_signout_epoch, passkey_id, SHA-256(passkey SPKI),
// device_id, and non-bearer vault_binding_id (§1.5 #2).
func (h *Handler) readCookieV3MAC(passkey store.Passkey, deviceIDRaw, vaultBindingIDRaw []byte, gen, devRevVer, signoutEpoch uint64, endsAt int64) []byte {
	m := hmac.New(sha256.New, h.o.ReadCookieKey)
	m.Write([]byte(readCookieV3Label))
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(endsAt)))
	m.Write(binary.BigEndian.AppendUint64(nil, gen))
	m.Write(binary.BigEndian.AppendUint64(nil, devRevVer))
	m.Write(binary.BigEndian.AppendUint64(nil, signoutEpoch))
	m.Write(passkey.CredentialID)
	keyHash := sha256.Sum256(passkey.PublicKey)
	m.Write(keyHash[:])
	m.Write(deviceIDRaw)
	m.Write(vaultBindingIDRaw)
	return m.Sum(nil)
}

// parsedReadCookieV3 holds the validated components of an HttpOnly __Host-scro-read v3 cookie.
type parsedReadCookieV3 struct {
	Passkey           store.Passkey
	PasskeyIDB64      string
	DeviceID          string
	DeviceIDRaw       []byte
	EnforcementGen    uint64
	DeviceRevVer      uint64
	GlobalSignout     uint64
	VaultBindingID    string
	VaultBindingIDRaw []byte
	EndsAt            int64
}

// setReadCookieV3 mints and sets an HttpOnly __Host-scro-read v3 cookie (§1.5 #2).
func (h *Handler) setReadCookieV3(w http.ResponseWriter, passkey store.Passkey, deviceID, genStr, devRevVerStr, signoutEpochStr, vaultBindingID string) error {
	deviceIDRaw, err := devices.ValidateB32(deviceID)
	if err != nil {
		return err
	}
	vbRaw, err := devices.ValidateB16(vaultBindingID)
	if err != nil {
		return err
	}
	gen, err := devices.ValidateD0(genStr)
	if err != nil {
		return err
	}
	devRevVer, err := devices.ValidateDPlus(devRevVerStr)
	if err != nil {
		return err
	}
	signoutEpoch, err := devices.ValidateDPlus(signoutEpochStr)
	if err != nil {
		return err
	}
	end := h.o.Now().Add(ReadCookieLifetime).Unix()
	mac := h.readCookieV3MAC(passkey, deviceIDRaw, vbRaw, gen, devRevVer, signoutEpoch, end)
	val := strings.Join([]string{
		"v3",
		devices.EncodeB64u(passkey.CredentialID),
		deviceID,
		genStr,
		devRevVerStr,
		signoutEpochStr,
		vaultBindingID,
		strconv.FormatInt(end, 10),
		devices.EncodeB64u(mac),
	}, ".")
	http.SetCookie(w, &http.Cookie{
		Name:     ReadCookieName,
		Value:    val,
		Path:     "/",
		MaxAge:   int(ReadCookieLifetime / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

// parseReadCookieV3 parses and verifies the v3 cookie MAC, expiry, and listed passkey.
func (h *Handler) parseReadCookieV3(r *http.Request) (parsedReadCookieV3, bool) {
	c, err := r.Cookie(ReadCookieName)
	if err != nil {
		return parsedReadCookieV3{}, false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 9 || parts[0] != "v3" {
		return parsedReadCookieV3{}, false
	}
	pkID, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(pkID) == 0 {
		return parsedReadCookieV3{}, false
	}
	devIDRaw, err := devices.ValidateB32(parts[2])
	if err != nil {
		return parsedReadCookieV3{}, false
	}
	gen, err := devices.ValidateD0(parts[3])
	if err != nil {
		return parsedReadCookieV3{}, false
	}
	devRevVer, err := devices.ValidateDPlus(parts[4])
	if err != nil {
		return parsedReadCookieV3{}, false
	}
	signoutEpoch, err := devices.ValidateDPlus(parts[5])
	if err != nil {
		return parsedReadCookieV3{}, false
	}
	vbRaw, err := devices.ValidateB16(parts[6])
	if err != nil {
		return parsedReadCookieV3{}, false
	}
	end, err := strconv.ParseInt(parts[7], 10, 64)
	if err != nil || h.o.Now().Unix() >= end {
		return parsedReadCookieV3{}, false
	}
	mac, err := devices.ValidateB32(parts[8])
	if err != nil {
		return parsedReadCookieV3{}, false
	}
	p, ok := h.listed(pkID)
	if !ok {
		return parsedReadCookieV3{}, false
	}
	want := h.readCookieV3MAC(p, devIDRaw, vbRaw, gen, devRevVer, signoutEpoch, end)
	if !hmac.Equal(mac, want) {
		return parsedReadCookieV3{}, false
	}
	return parsedReadCookieV3{
		Passkey:           p,
		PasskeyIDB64:      parts[1],
		DeviceID:          parts[2],
		DeviceIDRaw:       devIDRaw,
		EnforcementGen:    gen,
		DeviceRevVer:      devRevVer,
		GlobalSignout:     signoutEpoch,
		VaultBindingID:    parts[6],
		VaultBindingIDRaw: vbRaw,
		EndsAt:            end,
	}, true
}

// setReadCookie binds the cookie to the key that verified the tap. Its value
// is `<id>.<end>.<MAC>` with the id and MAC in base64url (C302).
func (h *Handler) setReadCookie(w http.ResponseWriter, passkey store.Passkey) {
	end := h.o.Now().Add(ReadCookieLifetime).Unix()
	b64 := base64.RawURLEncoding.EncodeToString
	http.SetCookie(w, &http.Cookie{
		Name:     ReadCookieName,
		Value:    b64(passkey.CredentialID) + "." + strconv.FormatInt(end, 10) + "." + b64(h.readCookieMAC(passkey, end)),
		Path:     "/",
		MaxAge:   int(ReadCookieLifetime / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

// readCookiePasskey returns the listed passkey authenticated by r's read cookie,
// if its MAC verifies and its end has not passed. When R21 enforcement is
// active (mode == "enforced"), legacy v2 cookies are immediately rejected and a
// verified v3 cookie is required (§1.5).
func (h *Handler) readCookiePasskey(r *http.Request) (store.Passkey, bool) {
	if h.dev != nil && h.dev.isEnforced() {
		c, ok := h.parseReadCookieV3(r)
		if !ok {
			return store.Passkey{}, false
		}
		return c.Passkey, true
	}
	if c, ok := h.parseReadCookieV3(r); ok {
		return c.Passkey, true
	}
	c, err := r.Cookie(ReadCookieName)
	if err != nil {
		return store.Passkey{}, false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 {
		return store.Passkey{}, false
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return store.Passkey{}, false
	}
	end, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return store.Passkey{}, false
	}
	mac, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || h.o.Now().Unix() >= end {
		return store.Passkey{}, false
	}
	p, ok := h.listed(id)
	if !ok || !hmac.Equal(mac, h.readCookieMAC(p, end)) {
		return store.Passkey{}, false
	}
	return p, true
}

// canRead reports whether r carries a read cookie whose MAC verifies, whose
// end has not passed and whose passkey is still on the list.
func (h *Handler) canRead(r *http.Request) bool {
	_, ok := h.readCookiePasskey(r)
	return ok
}

// readers serves next only to a browser that canRead; any other gets 401
// read_tap_needed (C302). In R21 enforced mode, every protected Vault read
// requires HttpOnly __Host-scro-read v3 + Type C http_v1 X-Scro-Device-Proof
// (purpose "vault.read") verified against live external Fence (§5.2).
func (h *Handler) readers(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.dev != nil && h.dev.isEnforcedOrFenced() {
			// The vault.read proof binds the exact request body: POST readers
			// routes carry JSON bodies signed over their bytes (readJSON).
			// For body-bearing methods, read the body capped at the handlers'
			// own limit, verify over it, then restore it for the wrapped
			// handler. GET/HEAD carry no body and verify over nil.
			var body []byte
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				read, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
				if err != nil {
					var tooLarge *http.MaxBytesError
					if errors.As(err, &tooLarge) {
						h.writeError(w, tooLargeError(MaxBodyBytes))
					} else {
						h.writeError(w, badRequest("request body could not be read"))
					}
					return
				}
				body = read
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
			if err := h.verifyEnforcedVaultRead(r, body); err != nil {
				h.writeError(w, err)
				return
			}
			next(w, r)
			return
		}
		if !h.canRead(r) {
			h.writeError(w, readTapNeeded())
			return
		}
		next(w, r)
	}
}

func readTapNeeded() error {
	return unauthorized("read_tap_needed", "Sign in to the vault with your passkey.")
}

func (h *Handler) privateApprovalPeer(r *http.Request) bool {
	if r.TLS == nil || !h.o.PrivateApprovalPeers.IsValid() {
		return false
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && h.o.PrivateApprovalPeers.Contains(peer.Addr().Unmap())
}

func (h *Handler) approvalReaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h.checkGateRead(r, true, nil); err != nil { // GET route: no body to bind
			h.writeError(w, err)
			return
		}
		next(w, r)
	}
}

// A read tap on the unverified passkey list can read vault metadata while
// locked. Gate data needs the list to have verified under the vault key.
// In R21 enforced mode, PrivateApprovalPeers does NOT bypass v3 + vault.read proof (§5.2).
// checkGateRead verifies the enforced vault.read proof over rawBody (the
// exact request bytes, already read capped by the caller for body-bearing
// routes; nil only for bodyless GET routes).
func (h *Handler) checkGateRead(r *http.Request, allowPrivatePeer bool, rawBody []byte) error {
	_, err := h.checkGateReadPrincipal(r, allowPrivatePeer, rawBody)
	return err
}

// checkGateReadPrincipal enforces the same gate-read checks as checkGateRead
// and returns the authenticated passkey's EffectivePrincipalID when the call
// was authenticated by a read cookie (empty for an unauthenticated private
// peer when allowPrivatePeer is true).
func (h *Handler) checkGateReadPrincipal(r *http.Request, allowPrivatePeer bool, rawBody []byte) (string, error) {
	if h.dev != nil && h.dev.isEnforcedOrFenced() {
		cookie, _, err := h.verifyEnforcedVaultReadDetails(r, rawBody)
		if err != nil {
			return "", err
		}
		if _, ok := h.VerifiedPasskeys(); !ok {
			return "", &apiError{http.StatusServiceUnavailable, "passkeys_unavailable", "Unlock the vault to verify its passkeys."}
		}
		return cookie.Passkey.EffectivePrincipalID(), nil
	}
	p, hasCookie := h.readCookiePasskey(r)
	if !(allowPrivatePeer && h.privateApprovalPeer(r)) && !hasCookie {
		return "", readTapNeeded()
	}
	if _, ok := h.VerifiedPasskeys(); !ok {
		return "", &apiError{http.StatusServiceUnavailable, "passkeys_unavailable", "Unlock the vault to verify its passkeys."}
	}
	if !hasCookie {
		return "", nil
	}
	return p.EffectivePrincipalID(), nil
}
