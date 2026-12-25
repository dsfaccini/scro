package attestation

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

func decodeSinglePEMCert(data []byte) ([]byte, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificate file must hold a PEM CERTIFICATE block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("certificate file must contain exactly one certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !bytes.Equal(cert.Raw, block.Bytes) {
		return nil, errors.New("certificate PEM does not contain canonical X.509 DER")
	}
	return block.Bytes, nil
}
