package sshkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
)

// Key types Generate makes.
const (
	TypeP384           = "p384"
	TypeP521           = "p521"
	TypeMLDSA44Ed25519 = "mldsa44-ed25519"
	TypeRSA3072        = "rsa3072"
)

// DefaultType is the key type scro generates when the person names none.
const DefaultType = TypeP384

// GenerateTypes lists the key types Generate makes, the default first.
var GenerateTypes = []string{TypeP384, TypeMLDSA44Ed25519, TypeP521, TypeRSA3072}

// MaxPrivateKeyBytes bounds a private key file.
const MaxPrivateKeyBytes = 32 << 10

// ErrPassphrase means a private key file is encrypted with a passphrase.
var ErrPassphrase = errors.New("the private key has a passphrase: remove it from a copy with ssh-keygen -p, import the copy, then delete it")

// ErrConvert means a PKCS #8 or SEC 1 file does not parse. macOS ssh-keygen
// writes EC keys in those formats with the curve spelled out instead of named,
// which scro refuses: a spelled-out curve can be a forged one.
var ErrConvert = errors.New("cannot read this PEM private key: rewrite a copy in the OpenSSH format with ssh-keygen -p, import the copy, then delete it")

// PrivateKey is an SSH private key that can sign.
type PrivateKey struct {
	pub     *PublicKey
	ecdsa   *ecdsa.PrivateKey
	ed25519 ed25519.PrivateKey
	mldsa   *mldsa.PrivateKey
	rsa     *rsa.PrivateKey
}

// Public returns the public half.
func (k *PrivateKey) Public() *PublicKey { return k.pub }

// Generate makes a new private key of one of GenerateTypes.
func Generate(keyType string) (*PrivateKey, error) {
	switch keyType {
	case TypeP384, TypeP521:
		alg := AlgP384
		if keyType == TypeP521 {
			alg = AlgP521
		}
		curve, _ := curveOf(alg)
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, err
		}
		return fromECDSA(priv)
	case TypeMLDSA44Ed25519:
		seeds := make([]byte, mldsa.PrivateKeySize+ed25519.SeedSize)
		defer clear(seeds)
		if _, err := rand.Read(seeds); err != nil {
			return nil, err
		}
		return fromCompositeSeeds(seeds)
	case TypeRSA3072:
		priv, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, err
		}
		return fromRSA(priv)
	}
	return nil, errors.New("unknown ssh key type")
}

func withPublic(k *PrivateKey, blob []byte) (*PrivateKey, error) {
	pub, err := ParsePublicKey(blob)
	if err != nil {
		return nil, err
	}
	k.pub = pub
	return k, nil
}

func fromECDSA(priv *ecdsa.PrivateKey) (*PrivateKey, error) {
	for _, alg := range []string{AlgP256, AlgP384, AlgP521} {
		if curve, _ := curveOf(alg); curve == priv.Curve {
			point, err := priv.PublicKey.Bytes()
			if err != nil {
				return nil, err
			}
			return withPublic(&PrivateKey{ecdsa: priv}, ecdsaBlob(alg, point))
		}
	}
	return nil, errors.New("unsupported ecdsa curve")
}

func fromEd25519(priv ed25519.PrivateKey) (*PrivateKey, error) {
	return withPublic(&PrivateKey{ed25519: priv}, rawBlob(AlgEd25519, priv[ed25519.SeedSize:]))
}

func fromCompositeSeeds(seeds []byte) (*PrivateKey, error) {
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seeds[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	ec := ed25519.NewKeyFromSeed(seeds[mldsa.PrivateKeySize:])
	return withPublic(&PrivateKey{mldsa: pq, ed25519: ec}, rawBlob(AlgMLDSA44Ed25519, pq.PublicKey().Bytes(), ec[ed25519.SeedSize:]))
}

func fromRSA(priv *rsa.PrivateKey) (*PrivateKey, error) {
	if len(priv.Primes) != 2 {
		return nil, errors.New("rsa key must have two primes")
	}
	if n := priv.N.BitLen(); n < MinRSABits || n > MaxRSABits {
		return nil, fmt.Errorf("rsa key must have %d to %d bits", MinRSABits, MaxRSABits)
	}
	if err := priv.Validate(); err != nil {
		return nil, errors.New("rsa key is inconsistent")
	}
	priv.Precompute()
	return withPublic(&PrivateKey{rsa: priv}, rsaBlob(&priv.PublicKey))
}

// Sign signs data and returns the wire signature. sigAlg names the signature
// algorithm; "" takes the first of the key's SignatureAlgorithms.
func (k *PrivateKey) Sign(data []byte, sigAlg string) ([]byte, error) {
	algs := k.pub.SignatureAlgorithms()
	if sigAlg == "" {
		sigAlg = algs[0]
	}
	allowed := false
	for _, a := range algs {
		allowed = allowed || a == sigAlg
	}
	if !allowed {
		return nil, errors.New("signature algorithm does not fit the ssh key")
	}
	var sig []byte
	switch k.pub.algorithm {
	case AlgP256, AlgP384, AlgP521:
		r, s, err := ecdsa.Sign(rand.Reader, k.ecdsa, ecdsaDigest(k.pub.algorithm, data))
		if err != nil {
			return nil, err
		}
		sig = AppendMpint(AppendMpint(nil, r), s)
	case AlgEd25519:
		sig = ed25519.Sign(k.ed25519, data)
	case AlgMLDSA44Ed25519:
		var err error
		if sig, err = signComposite(k.mldsa, k.ed25519, data); err != nil {
			return nil, err
		}
	case AlgRSA:
		hash, digest := rsaDigest(sigAlg, data)
		if hash == crypto.Hash(0) {
			return nil, errors.New("unsupported rsa signature algorithm")
		}
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, k.rsa, hash, digest); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unsupported ssh key algorithm")
	}
	return AppendString(AppendString(nil, sigAlg), sig), nil
}

const (
	openSSHPEMType = "OPENSSH PRIVATE KEY"
	openSSHMagic   = "openssh-key-v1\x00"
)

// ParsePrivateKey reads one unencrypted private key file: the OpenSSH format,
// PKCS #8, SEC 1 or PKCS #1.
func ParsePrivateKey(file []byte) (*PrivateKey, error) {
	if len(file) > MaxPrivateKeyBytes {
		return nil, errors.New("private key file is too large")
	}
	block, rest := pem.Decode(file)
	if block == nil {
		return nil, errors.New("not a PEM private key file")
	}
	defer clear(block.Bytes)
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("private key file holds more than one key")
	}
	if block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["DEK-Info"] != "" {
		return nil, ErrPassphrase
	}
	switch block.Type {
	case openSSHPEMType:
		return parseOpenSSH(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrConvert
		}
		switch key := key.(type) {
		case *ecdsa.PrivateKey:
			return fromECDSA(key)
		case ed25519.PrivateKey:
			return fromEd25519(key)
		case *rsa.PrivateKey:
			return fromRSA(key)
		}
		return nil, errors.New("unsupported private key algorithm")
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrConvert
		}
		return fromECDSA(key)
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("private key file is not a valid RSA key")
		}
		return fromRSA(key)
	case "DSA PRIVATE KEY":
		return nil, errors.New("DSA keys are not supported")
	}
	return nil, errors.New("unsupported private key file")
}

func parseOpenSSH(b []byte) (*PrivateKey, error) {
	body, ok := bytes.CutPrefix(b, []byte(openSSHMagic))
	if !ok {
		return nil, errors.New("private key file is not in the OpenSSH format")
	}
	r := NewReader(body)
	cipherName, kdfName, kdfOptions, n := string(r.String()), string(r.String()), r.String(), r.Uint32()
	pubBlob, private := r.String(), r.String()
	if err := r.Done(); err != nil {
		return nil, err
	}
	if cipherName != "none" || kdfName != "none" || len(kdfOptions) != 0 {
		return nil, ErrPassphrase
	}
	if n != 1 {
		return nil, errors.New("private key file must hold one key")
	}
	r = NewReader(private)
	if r.Uint32() != r.Uint32() {
		return nil, errors.New("private key file is corrupt")
	}
	alg := string(r.String())
	var (
		k   *PrivateKey
		err error
	)
	switch alg {
	case AlgP256, AlgP384, AlgP521:
		curve, name := curveOf(alg)
		gotName, _, d := string(r.String()), r.String(), r.Mpint()
		if r.Err() != nil {
			return nil, r.Err()
		}
		size := (curve.Params().N.BitLen() + 7) / 8
		if gotName != name || d.BitLen() > size*8 {
			return nil, errors.New("private key file is corrupt")
		}
		raw := d.FillBytes(make([]byte, size))
		defer clear(raw)
		priv, perr := ecdsa.ParseRawPrivateKey(curve, raw)
		if perr != nil {
			return nil, errors.New("private key file holds an invalid EC key")
		}
		k, err = fromECDSA(priv)
	case AlgEd25519:
		_, priv := r.String(), r.String()
		if r.Err() != nil {
			return nil, r.Err()
		}
		if len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("private key file is corrupt")
		}
		k, err = fromEd25519(ed25519.NewKeyFromSeed(priv[:ed25519.SeedSize]))
	case AlgMLDSA44Ed25519:
		_, seeds := r.String(), r.String()
		if r.Err() != nil {
			return nil, r.Err()
		}
		if len(seeds) != mldsa.PrivateKeySize+ed25519.SeedSize {
			return nil, errors.New("private key file is corrupt")
		}
		k, err = fromCompositeSeeds(seeds)
	case AlgRSA:
		nInt, e, d, _, p, q := r.Mpint(), r.Mpint(), r.Mpint(), r.Mpint(), r.Mpint(), r.Mpint()
		if r.Err() != nil {
			return nil, r.Err()
		}
		if !e.IsInt64() || e.Int64() > 1<<31-1 {
			return nil, errors.New("rsa key has an unsupported exponent")
		}
		k, err = fromRSA(&rsa.PrivateKey{PublicKey: rsa.PublicKey{N: nInt, E: int(e.Int64())}, D: d, Primes: []*big.Int{p, q}})
	case "ssh-dss":
		return nil, errors.New("ssh-dss keys are not supported")
	default:
		return nil, errors.New("unsupported private key algorithm")
	}
	if err != nil {
		return nil, err
	}
	_ = r.String() // comment
	if r.Err() != nil {
		return nil, r.Err()
	}
	if r.Len() >= 8 {
		return nil, errors.New("private key file has invalid padding")
	}
	for i := byte(1); r.Len() > 0; i++ {
		if r.Byte() != i {
			return nil, errors.New("private key file has invalid padding")
		}
	}
	// The public half in the file's clear part must be the one the private half makes.
	if !bytes.Equal(pubBlob, k.pub.blob) {
		return nil, errors.New("private key file pairs two different keys")
	}
	return k, nil
}

// MarshalOpenSSH returns the unencrypted OpenSSH private key file of k. The
// caller clears the result.
func (k *PrivateKey) MarshalOpenSSH(comment string) ([]byte, error) {
	var check [4]byte
	if _, err := rand.Read(check[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(check[:])
	p := make([]byte, 0, 4096)
	p = binary.BigEndian.AppendUint32(p, n)
	p = binary.BigEndian.AppendUint32(p, n)
	p = AppendString(p, k.pub.algorithm)
	switch k.pub.algorithm {
	case AlgP256, AlgP384, AlgP521:
		_, name := curveOf(k.pub.algorithm)
		point, err := k.ecdsa.PublicKey.Bytes()
		if err != nil {
			return nil, err
		}
		raw, err := k.ecdsa.Bytes()
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		p = AppendString(p, name)
		p = AppendString(p, point)
		p = AppendMpint(p, new(big.Int).SetBytes(raw))
	case AlgEd25519:
		p = AppendString(p, k.ed25519[ed25519.SeedSize:])
		p = AppendString(p, k.ed25519)
	case AlgMLDSA44Ed25519:
		pqSeed := k.mldsa.Bytes()
		defer clear(pqSeed)
		p = AppendString(p, append(k.mldsa.PublicKey().Bytes(), k.ed25519[ed25519.SeedSize:]...))
		p = binary.BigEndian.AppendUint32(p, mldsa.PrivateKeySize+ed25519.SeedSize)
		p = append(p, pqSeed...)
		p = append(p, k.ed25519[:ed25519.SeedSize]...)
	case AlgRSA:
		k.rsa.Precompute()
		p = AppendMpint(p, k.rsa.N)
		p = AppendMpint(p, big.NewInt(int64(k.rsa.E)))
		p = AppendMpint(p, k.rsa.D)
		p = AppendMpint(p, k.rsa.Precomputed.Qinv)
		p = AppendMpint(p, k.rsa.Primes[0])
		p = AppendMpint(p, k.rsa.Primes[1])
	default:
		return nil, errors.New("unsupported ssh key algorithm")
	}
	p = AppendString(p, comment)
	for i := byte(1); len(p)%8 != 0; i++ {
		p = append(p, i)
	}
	defer clear(p)
	b := []byte(openSSHMagic)
	b = AppendString(b, "none")
	b = AppendString(b, "none")
	b = AppendString(b, "")
	b = binary.BigEndian.AppendUint32(b, 1)
	b = AppendString(b, k.pub.blob)
	b = AppendString(b, p)
	defer clear(b)
	return pem.EncodeToMemory(&pem.Block{Type: openSSHPEMType, Bytes: b}), nil
}

// Destroy overwrites the key material this package can reach. Copies the
// standard library keeps inside its key types last until the garbage
// collector frees them.
func (k *PrivateKey) Destroy() {
	if k == nil {
		return
	}
	clear(k.ed25519)
	if k.rsa != nil {
		for _, n := range append([]*big.Int{k.rsa.D, k.rsa.Precomputed.Dp, k.rsa.Precomputed.Dq, k.rsa.Precomputed.Qinv}, k.rsa.Primes...) {
			if n != nil {
				clear(n.Bits())
			}
		}
	}
	k.ecdsa, k.ed25519, k.mldsa, k.rsa = nil, nil, nil, nil
}
