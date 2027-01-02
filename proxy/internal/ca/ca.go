// Package ca loads or creates the proxy CA and mints leaf certificates with it.
//
// The proxy CA lives in the data directory as ca.key (PKCS #8, mode 0600) and
// ca.pem. ca.key stays plaintext so the proxy listener works while the vault is
// locked (DECISIONS.md D20).
package ca

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	KeyFile  = "ca.key"
	CertFile = "ca.pem"

	caLifetime = 10 * 365 * 24 * time.Hour
	// LeafLifetime is how long a leaf certificate is valid after it is minted.
	LeafLifetime = 72 * time.Hour
	// leafRenewBefore is how long before expiry a cached leaf is replaced.
	leafRenewBefore = 24 * time.Hour
	// clockSkew backdates NotBefore so a client with a slow clock accepts a fresh leaf.
	clockSkew = time.Hour
	// maxCachedLeaves bounds the leaf cache; an SNI value is client input.
	maxCachedLeaves = 1024
)

type leafEntry struct {
	key  string
	cert *tls.Certificate
	gen  uint64
	elem *list.Element
}

type leafCall struct {
	done  chan struct{}
	cert  *tls.Certificate
	err   error
	stale bool
}

// CA is the proxy CA. It is safe for concurrent use.
type CA struct {
	dir string
	now func() time.Time

	mu       sync.Mutex
	gen      uint64
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey
	certPEM  []byte
	leaves   map[string]*leafEntry
	order    list.List // front is most recently used
	inflight map[string]*leafCall
	// proxyHosts are the names the leaf for a client without SNI carries
	// besides the local IP address (SetProxyHosts).
	proxyHosts []string
}

// LoadOrCreate loads the proxy CA from dir, or creates it when neither file
// exists. One file without the other is an error, so a half-written CA is never
// replaced silently. now is the clock; nil means time.Now.
func LoadOrCreate(dir string, now func() time.Time) (*CA, error) {
	if now == nil {
		now = time.Now
	}
	keyPath, certPath := filepath.Join(dir, KeyFile), filepath.Join(dir, CertFile)
	keyExists, err := exists(keyPath)
	if err != nil {
		return nil, err
	}
	certExists, err := exists(certPath)
	if err != nil {
		return nil, err
	}
	switch {
	case keyExists && certExists:
		c, err := load(keyPath, certPath, now)
		if err != nil {
			return nil, err
		}
		c.dir = dir
		return c, nil
	case keyExists || certExists:
		return nil, fmt.Errorf("proxy CA: found only one of %s and %s in %s", KeyFile, CertFile, dir)
	}
	return create(dir, keyPath, certPath, now)
}

// LoadExisting opens the installed proxy CA without creating or rotating it.
func LoadExisting(dir string) (*CA, error) {
	return load(filepath.Join(dir, KeyFile), filepath.Join(dir, CertFile), time.Now)
}

// IssueServerCertificate issues one leaf with exactly the supplied TLS identities.
// The caller defines the scope before handing the leaf to a listener.
func (c *CA) IssueServerCertificate(hosts []string) ([]byte, error) {
	if len(hosts) == 0 {
		return nil, errors.New("proxy CA: a server certificate needs an identity")
	}
	var dns []string
	var ips []net.IP
	for _, host := range hosts {
		name, ip, err := leafName(host)
		if err != nil {
			return nil, err
		}
		if ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, name)
		}
	}
	c.mu.Lock()
	caCert, caKey, now := c.cert, c.key, c.now()
	c.mu.Unlock()
	leaf, err := mintServerWith(caCert, caKey, hosts[0], ips, dns, now)
	if err != nil {
		return nil, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...), nil
}

func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func load(keyPath, certPath string, now func() time.Time) (*CA, error) {
	info, err := os.Lstat(keyPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("proxy CA: %s is not a regular file", KeyFile)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("proxy CA: %s has mode %o; want 0600", KeyFile, info.Mode().Perm())
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil || kb.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("proxy CA: %s is not a PEM private key", KeyFile)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("proxy CA: parse %s: %w", KeyFile, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || (key.Curve != elliptic.P256() && key.Curve != elliptic.P384()) {
		return nil, fmt.Errorf("proxy CA: %s is not an ECDSA P-256 or P-384 key", KeyFile)
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("proxy CA: %s is not a PEM certificate", CertFile)
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("proxy CA: parse %s: %w", CertFile, err)
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("proxy CA: %s is not a CA certificate", CertFile)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, fmt.Errorf("proxy CA: %s does not match %s", KeyFile, CertFile)
	}
	return newCA(cert, key, pem.EncodeToMemory(cb), now), nil
}

func generateCA(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ski := sha256.Sum256(pub)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "scro CA", Organization: []string{"scro"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski[:20],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer clear(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, key, keyPEM, certPEM, nil
}

func create(dir, keyPath, certPath string, now func() time.Time) (*CA, error) {
	cert, key, keyPEM, certPEM, err := generateCA(now())
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := writePairAtomic(keyPath, keyPEM, certPath, certPEM); err != nil {
		return nil, err
	}
	c := newCA(cert, key, certPEM, now)
	c.dir = dir
	return c, nil
}

// Rotate replaces the proxy CA with a newly generated ECDSA P-384 CA, writes
// ca.key and ca.pem in the CA's directory (when backed by one), and clears the
// leaf cache so every new TLS handshake chains to the new CA without a restart.
func (c *CA) Rotate() error {
	cert, key, keyPEM, certPEM, err := generateCA(c.now())
	if err != nil {
		return err
	}
	defer clear(keyPEM)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dir != "" {
		if err := writePairAtomic(filepath.Join(c.dir, KeyFile), keyPEM, filepath.Join(c.dir, CertFile), certPEM); err != nil {
			return err
		}
	}
	c.gen++
	c.cert = cert
	c.key = key
	c.certPEM = certPEM
	clear(c.leaves)
	c.order.Init()
	return nil
}

func newCA(cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM []byte, now func() time.Time) *CA {
	return &CA{
		cert:     cert,
		key:      key,
		certPEM:  certPEM,
		now:      now,
		leaves:   map[string]*leafEntry{},
		inflight: map[string]*leafCall{},
	}
}

// writeTempSync writes data to a temporary file in path's directory with mode,
// syncs it, closes it, and returns its path.
func writeTempSync(path string, data []byte, mode fs.FileMode) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	ok = true
	return tmp, nil
}

// writePairAtomic stages and fsyncs both ca.key and ca.pem before renaming
// either into place, so a write failure (such as a full disk) never leaves a
// mismatched pair.
func writePairAtomic(keyPath string, keyPEM []byte, certPath string, certPEM []byte) error {
	keyTmp, err := writeTempSync(keyPath, keyPEM, 0o600)
	if err != nil {
		return err
	}
	certTmp, err := writeTempSync(certPath, certPEM, 0o644)
	if err != nil {
		_ = os.Remove(keyTmp)
		return err
	}
	if err := os.Rename(keyTmp, keyPath); err != nil {
		_ = os.Remove(keyTmp)
		_ = os.Remove(certTmp)
		return err
	}
	if err := os.Rename(certTmp, certPath); err != nil {
		_ = os.Remove(certTmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(keyPath)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// PEM returns the proxy CA certificate in PEM form, for the vault page
// download and an agent machine's SSL_CERT_FILE.
func (c *CA) PEM() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.certPEM...)
}

// Certificate returns the proxy CA certificate.
func (c *CA) Certificate() *x509.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cert
}

// CurveName returns the proxy CA key's curve name ("P-384" or "P-256").
func (c *CA) CurveName() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.key.Curve.Params().Name
}

// SHA256Hex returns the lowercase hex SHA-256 digest of the proxy CA
// certificate's DER bytes, matching scro setup env's ca-sha256.
func (c *CA) SHA256Hex() string {
	c.mu.Lock()
	raw := c.cert.Raw
	c.mu.Unlock()
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Info returns the active proxy CA's OpenSSL subject hash, key curve name,
// and lowercase hex SHA-256 DER digest from a single generation under one lock.
func (c *CA) Info() (subjectHash, curveName, sha256Hex string, err error) {
	c.mu.Lock()
	rawSubject := c.cert.RawSubject
	raw := c.cert.Raw
	curveName = c.key.Curve.Params().Name
	c.mu.Unlock()

	subjectHash, err = subjectHashOf(rawSubject)
	if err != nil {
		return "", "", "", err
	}
	sum := sha256.Sum256(raw)
	return subjectHash, curveName, hex.EncodeToString(sum[:]), nil
}

// SubjectHash is the name OpenSSL gives the proxy CA in a hashed certificate
// directory, such as an agent machine's SSL_CERT_DIR (X509_NAME_hash): the
// first four bytes, little endian, of the SHA-1 of the subject's canonical
// encoding, where each attribute value is a UTF8String, lower case, with its
// white space trimmed and collapsed. SHA-1 names a file here; it secures
// nothing.
func (c *CA) SubjectHash() (string, error) {
	c.mu.Lock()
	rawSubject := c.cert.RawSubject
	c.mu.Unlock()
	return subjectHashOf(rawSubject)
}

func subjectHashOf(rawSubject []byte) (string, error) {
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(rawSubject, &rdns); err != nil || len(rest) != 0 {
		return "", errors.New("proxy CA: subject does not parse")
	}
	var canon []byte
	for _, rdn := range rdns {
		var atvs []byte
		for _, atv := range rdn {
			s, ok := atv.Value.(string)
			if !ok {
				return "", errors.New("proxy CA: subject attribute is not a string")
			}
			oid, err := asn1.Marshal(atv.Type)
			if err != nil {
				return "", err
			}
			val, err := asn1.MarshalWithParams(strings.Join(strings.Fields(strings.ToLower(s)), " "), "utf8")
			if err != nil {
				return "", err
			}
			seq, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: append(oid, val...)})
			if err != nil {
				return "", err
			}
			atvs = append(atvs, seq...)
		}
		set, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: atvs})
		if err != nil {
			return "", err
		}
		canon = append(canon, set...)
	}
	sum := sha1.Sum(canon)
	return fmt.Sprintf("%08x", binary.LittleEndian.Uint32(sum[:4])), nil
}

// SetProxyHosts sets the proxy hosts, the names agent machines give the proxy
// listener in HTTPS_PROXY, which config.Parse checked. The leaf for a client
// that sends no SNI carries them besides the local IP address: Node's https
// module connects to a TLS proxy without SNI and checks the leaf against the
// proxy's host. Call it once, before the proxy listener serves.
func (c *CA) SetProxyHosts(names []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.proxyHosts = append([]string(nil), names...)
}

// GetCertificate returns a leaf for the client's SNI name, or, when the client
// sent none, for the local IP address and the proxy hosts. It fits
// tls.Config.GetCertificate.
func (c *CA) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello.ServerName != "" {
		return c.Leaf(hello.ServerName)
	}
	if hello.Conn == nil {
		return nil, errors.New("proxy CA: no server name and no connection")
	}
	ap, err := netip.ParseAddrPort(hello.Conn.LocalAddr().String())
	if err != nil {
		return nil, fmt.Errorf("proxy CA: no server name and local address unusable: %w", err)
	}
	a := ap.Addr().Unmap()
	if a.Zone() != "" {
		return nil, errors.New("proxy CA: IP address with zone")
	}
	c.mu.Lock()
	hosts := c.proxyHosts
	c.mu.Unlock()
	if len(hosts) == 0 {
		return c.Leaf(a.String())
	}
	// No SNI name holds a space, so this key never meets Leaf's.
	return c.cached(a.String()+" "+strings.Join(hosts, " "), a.String(), net.IP(a.AsSlice()), hosts)
}

// Leaf returns a leaf certificate for host, a DNS name or IP address without a
// port. A cached leaf is reused until it is within a day of expiry.
func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	name, ip, err := leafName(host)
	if err != nil {
		return nil, err
	}
	return c.cached(name, name, ip, nil)
}

// cached returns the leaf cached under key, or mints one for name, as an IP
// address when ip is set, plus the DNS names dns, and caches it. Key
// generation and X.509 signing run outside c.mu with per-key singleflight so
// cache misses never stall cache hits or duplicate work for the same host.
// Eviction at maxCachedLeaves is deterministic LRU.
func (c *CA) cached(key, name string, ip net.IP, dns []string) (*tls.Certificate, error) {
	for {
		now := c.now()
		c.mu.Lock()
		if e, ok := c.leaves[key]; ok && e.gen == c.gen && now.Before(e.cert.Leaf.NotAfter.Add(-leafRenewBefore)) {
			c.order.MoveToFront(e.elem)
			cert := e.cert
			c.mu.Unlock()
			return cert, nil
		}
		if call, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			<-call.done
			if call.stale {
				continue
			}
			return call.cert, call.err
		}
		call := &leafCall{done: make(chan struct{})}
		c.inflight[key] = call
		gen := c.gen
		caCert := c.cert
		caKey := c.key
		c.mu.Unlock()

		var (
			l   *tls.Certificate
			err error
		)
		if ip != nil {
			l, err = mintServerWith(caCert, caKey, name, []net.IP{ip}, dns, now)
		} else {
			l, err = mintServerWith(caCert, caKey, name, nil, []string{name}, now)
		}

		c.mu.Lock()
		stale := c.gen != gen
		if err == nil && !stale {
			if e, ok := c.leaves[key]; ok {
				e.cert = l
				e.gen = gen
				c.order.MoveToFront(e.elem)
			} else {
				if len(c.leaves) >= maxCachedLeaves {
					if back := c.order.Back(); back != nil {
						victim := back.Value.(*leafEntry)
						delete(c.leaves, victim.key)
						c.order.Remove(back)
					}
				}
				e := &leafEntry{key: key, cert: l, gen: gen}
				e.elem = c.order.PushFront(e)
				c.leaves[key] = e
			}
		}
		if c.inflight[key] == call {
			delete(c.inflight, key)
		}
		call.cert = l
		call.err = err
		call.stale = stale
		close(call.done)
		c.mu.Unlock()

		if stale {
			continue
		}
		return l, err
	}
}

func leafName(host string) (string, net.IP, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return "", nil, errors.New("proxy CA: IP address with zone")
		}
		return a.String(), net.IP(a.AsSlice()), nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "" || len(name) > 253 {
		return "", nil, errors.New("proxy CA: host name must be 1 to 253 characters")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return "", nil, errors.New("proxy CA: host name has an empty or long label")
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
				return "", nil, errors.New("proxy CA: host name may contain only letters, digits, '-', '_' and '.'")
			}
		}
	}
	return name, nil, nil
}

func mintServerWith(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, name string, ips []net.IP, dns []string, now time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(LeafLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        caCert.SubjectKeyId,
		IPAddresses:           ips,
		DNSNames:              dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, caCert.Raw}, PrivateKey: key, Leaf: leaf}, nil
}
