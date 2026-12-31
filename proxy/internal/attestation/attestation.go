// Package attestation builds offline-verifiable AMD SEV-SNP attestation
// bundles matching gate/apps/cli/src/attestation/schema.ts (version 1).
package attestation

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

const (
	// ReportSize is the exact byte length of an AMD SEV-SNP attestation report (0x4a0).
	ReportSize = 1184
	// UserDataSize is the exact byte length of SNP REPORT_DATA / request user_data.
	UserDataSize = 64
	// MaxCertsSize bounds the GHCB certificate buffer and individual cert files.
	MaxCertsSize = 64 * 1024
	// MaxNonceLen caps the URL-safe challenge nonce length.
	MaxNonceLen = 128

	certEntrySize = 24
)

var (
	// ErrUnavailable is returned when /dev/sev-guest or the full certificate chain is absent.
	ErrUnavailable = errors.New("attestation unavailable")
	// ErrBusy is returned when another attestation ioctl is already in flight.
	ErrBusy = errors.New("attestation busy")
	// ErrInvalidNonce is returned when the caller's nonce is missing, too long, or invalid.
	ErrInvalidNonce = errors.New("invalid nonce")

	// Mixed-endian UEFI/GHCB GUIDs per AMD 56860 and the Linux sev-guest ABI.
	// VLEK: a8074bc2-a25a-483e-aae6-39c045a0b8a1
	vlekGUID = [16]byte{0xc2, 0x4b, 0x07, 0xa8, 0x5a, 0xa2, 0x3e, 0x48, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0, 0xb8, 0xa1}
	// ASK: 4ab7b379-bbac-4fe4-a02f-05aef327c782
	askGUID = [16]byte{0x79, 0xb3, 0xb7, 0x4a, 0xac, 0xbb, 0xe4, 0x4f, 0xa0, 0x2f, 0x05, 0xae, 0xf3, 0x27, 0xc7, 0x82}
	// ARK: c0b406a4-a803-4952-9743-3fb6014cd0ae
	arkGUID  = [16]byte{0xa4, 0x06, 0xb4, 0xc0, 0x03, 0xa8, 0x52, 0x49, 0x97, 0x43, 0x3f, 0xb6, 0x01, 0x4c, 0xd0, 0xae}
	zeroGUID [16]byte
)

// Certificates holds base64-encoded X.509 DER certificates for the bundle.
type Certificates struct {
	Leaf         string `json:"leaf"`
	Intermediate string `json:"intermediate"`
	Root         string `json:"root"`
}

// Bundle matches the version 1 attestation bundle schema consumed by scro attest.
// MAAToken and CCEPolicy are populated only when Provider is "azure".
type Bundle struct {
	Version      int          `json:"version"`
	Provider     string       `json:"provider"`
	Report       string       `json:"report"`
	Certificates Certificates `json:"certificates"`
	Nonce        string       `json:"nonce"`
	RuntimeData  string       `json:"runtimeData"`
	MAAToken     string       `json:"maaToken,omitempty"`
	CCEPolicy    string       `json:"ccePolicy,omitempty"`
}

type runtimeDataPayload struct {
	Nonce              string `json:"nonce"`
	ProxyCASHA256      string `json:"proxy_ca_sha256,omitempty"`
	SettingsSHA256     string `json:"settings_sha256,omitempty"`
	VaultTLSSPKISHA256 string `json:"vault_tls_spki_sha256,omitempty"`
	UITLSSPKISHA256    string `json:"ui_tls_spki_sha256,omitempty"`
}

// HostedBindings supplies the additional digests bound into SEV-SNP REPORT_DATA
// for hosted deployments. When Required is true, BuildBundle fails closed with
// ErrUnavailable if any of proxy_ca_sha256, settings_sha256,
// vault_tls_spki_sha256, or ui_tls_spki_sha256 is absent, invalid, or unreadable.
type HostedBindings struct {
	Required       bool
	SettingsSHA256 string
	VaultTLSSPKI   func() (string, error)
	UITLSSPKI      func() (string, error)
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

// LeafSPKISHA256FromFile reads a single public X.509 certificate (PEM or DER)
// and returns the lowercase 64-hex SHA-256 of its DER SubjectPublicKeyInfo.
// It rejects private key blocks and multi-certificate bundles.
func LeafSPKISHA256FromFile(path string) (string, error) {
	der, err := LoadCertFileDER(path)
	if err != nil {
		return "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}

// RawEvidence holds the signed SNP report and raw GHCB certificate table bytes.
type RawEvidence struct {
	Report []byte
	Certs  []byte
}

// Reporter reads an extended SNP attestation report from the platform TEE.
type Reporter interface {
	GetExtReport(userData [UserDataSize]byte) (RawEvidence, error)
}

// Service generates fresh SNP attestation bundles for GET /v1/attestation.
type Service struct {
	reporter      Reporter
	intermediate  []byte
	root          []byte
	proxyCADigest func() string
	bindings      HostedBindings
	mu            sync.Mutex
}

// SetHostedBindings configures hosted-mode REPORT_DATA bindings on the service.
func (s *Service) SetHostedBindings(b HostedBindings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bindings = b
}

// NewService constructs an attestation Service. A nil reporter uses the
// platform default (/dev/sev-guest on Linux, ErrUnavailable elsewhere).
// intermediateDER and rootDER supply fallback AMD CA certificates when the
// hypervisor's GHCB certificate table provides only the leaf VLEK.
// proxyCADigest, when non-nil, returns the lowercase hex SHA-256 of the live
// proxy CA certificate's DER bytes (matching GET /v1/status ca_sha256).
func NewService(reporter Reporter, intermediateDER, rootDER []byte, proxyCADigest func() string) *Service {
	if reporter == nil {
		reporter = DefaultReporter()
	}
	return &Service{
		reporter:      reporter,
		intermediate:  bytes.Clone(intermediateDER),
		root:          bytes.Clone(rootDER),
		proxyCADigest: proxyCADigest,
	}
}

// ValidateNonce accepts 1..128 URL-safe RFC 3986 unreserved characters.
func ValidateNonce(raw string) bool {
	if len(raw) == 0 || len(raw) > MaxNonceLen {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if !ok {
			return false
		}
	}
	return true
}

// ParseCertTable extracts VLEK (leaf), ASK (intermediate), and ARK (root) DER
// blobs from a GHCB extended-report certificate table, failing closed on
// truncation, missing terminator, duplicate GUIDs, header aliasing, or overflow.
func ParseCertTable(buf []byte) (leaf, intermediate, root []byte, err error) {
	if len(buf) < certEntrySize {
		return nil, nil, nil, errors.New("certificate table too short")
	}
	headerEnd := uint64(0)
	terminated := false
	for off := uint64(0); off+certEntrySize <= uint64(len(buf)); off += certEntrySize {
		var guid [16]byte
		copy(guid[:], buf[off:off+16])
		entryOff := binary.LittleEndian.Uint32(buf[off+16 : off+20])
		entryLen := binary.LittleEndian.Uint32(buf[off+20 : off+24])
		if guid == zeroGUID {
			if entryOff != 0 || entryLen != 0 {
				return nil, nil, nil, errors.New("certificate table terminator has non-zero bounds")
			}
			headerEnd = off + certEntrySize
			terminated = true
			break
		}
	}
	if !terminated {
		return nil, nil, nil, errors.New("certificate table missing terminator entry")
	}
	for off := uint64(0); off+certEntrySize < headerEnd; off += certEntrySize {
		var guid [16]byte
		copy(guid[:], buf[off:off+16])
		entryOff := uint64(binary.LittleEndian.Uint32(buf[off+16 : off+20]))
		entryLen := uint64(binary.LittleEndian.Uint32(buf[off+20 : off+24]))
		if entryLen == 0 || entryOff < headerEnd || entryOff+entryLen > uint64(len(buf)) || entryOff+entryLen < entryOff {
			return nil, nil, nil, errors.New("certificate table entry out of bounds")
		}
		blob := bytes.Clone(buf[entryOff : entryOff+entryLen])
		switch guid {
		case vlekGUID:
			if leaf != nil {
				return nil, nil, nil, errors.New("duplicate VLEK entry in certificate table")
			}
			leaf = blob
		case askGUID:
			if intermediate != nil {
				return nil, nil, nil, errors.New("duplicate ASK entry in certificate table")
			}
			intermediate = blob
		case arkGUID:
			if root != nil {
				return nil, nil, nil, errors.New("duplicate ARK entry in certificate table")
			}
			root = blob
		}
	}
	return leaf, intermediate, root, nil
}

func buildRuntimeDataBytes(nonce string, proxyCADigest func() string, bindings HostedBindings, requireAll bool) ([]byte, error) {
	rd := runtimeDataPayload{Nonce: nonce}
	if proxyCADigest != nil {
		if digest := proxyCADigest(); digest != "" {
			if !isLowerHex64(digest) {
				return nil, fmt.Errorf("%w: invalid proxy_ca_sha256 digest", ErrUnavailable)
			}
			rd.ProxyCASHA256 = digest
		}
	}
	if bindings.SettingsSHA256 != "" {
		if !isLowerHex64(bindings.SettingsSHA256) {
			return nil, fmt.Errorf("%w: invalid settings_sha256 digest", ErrUnavailable)
		}
		rd.SettingsSHA256 = bindings.SettingsSHA256
	}
	if bindings.VaultTLSSPKI != nil {
		digest, err := bindings.VaultTLSSPKI()
		if err != nil {
			return nil, fmt.Errorf("%w: read vault TLS leaf certificate: %v", ErrUnavailable, err)
		}
		if !isLowerHex64(digest) {
			return nil, fmt.Errorf("%w: invalid vault_tls_spki_sha256 digest", ErrUnavailable)
		}
		rd.VaultTLSSPKISHA256 = digest
	}
	if bindings.UITLSSPKI != nil {
		digest, err := bindings.UITLSSPKI()
		if err != nil {
			return nil, fmt.Errorf("%w: read UI TLS leaf certificate: %v", ErrUnavailable, err)
		}
		if !isLowerHex64(digest) {
			return nil, fmt.Errorf("%w: invalid ui_tls_spki_sha256 digest", ErrUnavailable)
		}
		rd.UITLSSPKISHA256 = digest
	}
	if requireAll {
		for _, pair := range []struct{ name, val string }{
			{"proxy_ca_sha256", rd.ProxyCASHA256},
			{"settings_sha256", rd.SettingsSHA256},
			{"vault_tls_spki_sha256", rd.VaultTLSSPKISHA256},
			{"ui_tls_spki_sha256", rd.UITLSSPKISHA256},
		} {
			if pair.val == "" {
				return nil, fmt.Errorf("%w: missing required hosted binding %s", ErrUnavailable, pair.name)
			}
		}
	}
	runtimeBytes, err := json.Marshal(rd)
	if err != nil {
		return nil, fmt.Errorf("encode runtime data: %w", err)
	}
	return runtimeBytes, nil
}

// BuildBundle obtains a fresh SEV-SNP extended report binding nonce and the
// live proxy CA, hosted settings, and TLS leaf SPKI digests via SHA-256 in the
// first 32 bytes of REPORT_DATA (remaining 32 bytes zero-padded).
// When hosted bindings are marked Required, BuildBundle fails closed with
// ErrUnavailable if any of the four digests is missing, unreadable, or invalid.
func (s *Service) BuildBundle(nonce string) (Bundle, error) {
	if !ValidateNonce(nonce) {
		return Bundle{}, ErrInvalidNonce
	}
	if !s.mu.TryLock() {
		return Bundle{}, ErrBusy
	}
	defer s.mu.Unlock()

	runtimeBytes, err := buildRuntimeDataBytes(nonce, s.proxyCADigest, s.bindings, s.bindings.Required)
	if err != nil {
		return Bundle{}, err
	}
	var userData [UserDataSize]byte
	digest := sha256.Sum256(runtimeBytes)
	copy(userData[:32], digest[:])

	ev, err := s.reporter.GetExtReport(userData)
	if err != nil {
		return Bundle{}, err
	}
	if len(ev.Report) != ReportSize {
		return Bundle{}, fmt.Errorf("unexpected SNP report length %d", len(ev.Report))
	}
	leaf, inter, root, err := ParseCertTable(ev.Certs)
	if err != nil {
		return Bundle{}, err
	}
	if len(leaf) == 0 {
		return Bundle{}, fmt.Errorf("%w: missing VLEK leaf certificate", ErrUnavailable)
	}
	if len(inter) == 0 {
		inter = s.intermediate
	}
	if len(root) == 0 {
		root = s.root
	}
	if len(inter) == 0 || len(root) == 0 {
		return Bundle{}, fmt.Errorf("%w: missing AMD intermediate or root certificate", ErrUnavailable)
	}

	b64 := base64.StdEncoding.EncodeToString
	return Bundle{
		Version:  1,
		Provider: "aws",
		Report:   b64(ev.Report),
		Certificates: Certificates{
			Leaf:         b64(leaf),
			Intermediate: b64(inter),
			Root:         b64(root),
		},
		Nonce:       nonce,
		RuntimeData: b64(runtimeBytes),
	}, nil
}

// LoadCertFileDER reads a bounded file containing one X.509 certificate in
// either PEM or canonical DER form.
func LoadCertFileDER(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxCertsSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxCertsSize {
		return nil, fmt.Errorf("certificate file exceeds %d bytes", MaxCertsSize)
	}
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		return decodeSinglePEMCert(data)
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil || !bytes.Equal(cert.Raw, data) {
		return nil, errors.New("certificate file is not canonical X.509 DER")
	}
	return data, nil
}
