package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// MaxCertFileBytes bounds each certificate or private key file read from Caddy storage.
const MaxCertFileBytes = 256 * 1024

// ErrCertNotFound indicates that no valid certificate matching the host exists yet.
var ErrCertNotFound = errors.New("no valid certificate found")

// RelayCertSubdir is the subdirectory inside the relay fallback directory where
// synced vault TLS leaf pairs are placed for claim-relay's dynamic loader.
const RelayCertSubdir = "synced"

func readRegularFromRoot(root *os.Root, rel string) ([]byte, os.FileInfo, error) {
	info, err := root.Lstat(rel)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", rel)
	}
	if info.Size() <= 0 || info.Size() > MaxCertFileBytes {
		return nil, nil, fmt.Errorf("%s size %d out of bounds", rel, info.Size())
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxCertFileBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) == 0 || len(data) > MaxCertFileBytes {
		return nil, nil, fmt.Errorf("%s size out of bounds", rel)
	}
	return data, info, nil
}

// FindLatestKeyPair locates the valid, non-expired Caddy certificate/key pair for host
// under certDir using os.OpenRoot so symlinks cannot escape certDir.
func FindLatestKeyPair(certDir, host string, now time.Time) (crtPEM, keyPEM []byte, pair tls.Certificate, err error) {
	if !filepath.IsAbs(certDir) {
		return nil, nil, tls.Certificate{}, fmt.Errorf("cert dir must be absolute, got %q", certDir)
	}
	if !IsValidHostname(host) {
		return nil, nil, tls.Certificate{}, fmt.Errorf("invalid hostname %q", host)
	}
	root, err := os.OpenRoot(filepath.Clean(certDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, tls.Certificate{}, ErrCertNotFound
		}
		return nil, nil, tls.Certificate{}, err
	}
	defer root.Close()

	top, err := root.Open(".")
	if err != nil {
		return nil, nil, tls.Certificate{}, err
	}
	entries, err := top.ReadDir(-1)
	top.Close()
	if err != nil {
		return nil, nil, tls.Certificate{}, err
	}

	found := false
	var bestPath string
	var bestNotAfter time.Time
	var bestModTime time.Time

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		sub := entry.Name()
		if sub == "" || sub == "." || sub == ".." || strings.ContainsAny(sub, `/\`) {
			continue
		}
		hostDir := filepath.Join(sub, host)
		hInfo, err := root.Lstat(hostDir)
		if err != nil || !hInfo.Mode().IsDir() {
			continue
		}
		cp := filepath.Join(hostDir, host+".crt")
		kp := filepath.Join(hostDir, host+".key")
		cBytes, cInfo, err := readRegularFromRoot(root, cp)
		if err != nil {
			continue
		}
		kBytes, _, err := readRegularFromRoot(root, kp)
		if err != nil {
			continue
		}
		cand, err := tls.X509KeyPair(cBytes, kBytes)
		if err != nil || len(cand.Certificate) == 0 {
			continue
		}
		leaf, err := x509.ParseCertificate(cand.Certificate[0])
		if err != nil {
			continue
		}
		if err := leaf.VerifyHostname(host); err != nil {
			continue
		}
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			continue
		}
		cand.Leaf = leaf
		better := !found ||
			leaf.NotAfter.After(bestNotAfter) ||
			(leaf.NotAfter.Equal(bestNotAfter) && cInfo.ModTime().After(bestModTime)) ||
			(leaf.NotAfter.Equal(bestNotAfter) && cInfo.ModTime().Equal(bestModTime) && cp > bestPath)
		if better {
			found = true
			bestPath = cp
			crtPEM = cBytes
			keyPEM = kBytes
			pair = cand
			bestNotAfter = leaf.NotAfter
			bestModTime = cInfo.ModTime()
		}
	}
	if !found {
		return nil, nil, tls.Certificate{}, ErrCertNotFound
	}
	return crtPEM, keyPEM, pair, nil
}

func ensureRootOwnedDir(path string, groupGID int) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o750); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o750); err != nil {
			return err
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(path, 0, groupGID); err != nil {
				return err
			}
		}
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must not be group- or world-writable (mode %04o)", path, info.Mode().Perm())
	}
	if os.Geteuid() == 0 {
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
			return fmt.Errorf("%s must be owned by root", path)
		}
		if err := os.Chmod(path, 0o750); err != nil {
			return err
		}
		if err := os.Chown(path, 0, groupGID); err != nil {
			return err
		}
	}
	return nil
}

func writeFileAtomic(dir, name string, data []byte, groupGID int, mode os.FileMode) error {
	dst := filepath.Join(dir, name)
	if info, err := os.Lstat(dst); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", dst)
		}
		existing, rerr := os.ReadFile(dst)
		if rerr == nil && bytes.Equal(existing, data) && info.Mode().Perm() == mode {
			if os.Geteuid() != 0 {
				return nil
			}
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid == 0 && int(st.Gid) == groupGID {
				return nil
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(dir, name+".tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(0, groupGID); err != nil {
			tmp.Close()
			cleanup()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		cleanup()
		return err
	}
	return nil
}

// SyncRelayKeyPair copies only vaultHost's active Caddy TLS leaf certificate and key
// into <outDir>/synced/<vaultHost>/ with mode 0750 dirs and 0640 files owned by
// root:<groupGID>. This fallback lets non-root claim-relay run without any access to
// /data/caddy (keeping Caddy's UI host key and ACME account keys completely isolated).
// Provisioning dedicated /data/relay/server.{crt,key} avoids even this shared vault key.
func SyncRelayKeyPair(certDir, vaultHost, outDir string, groupGID int, now time.Time) error {
	if !filepath.IsAbs(outDir) {
		return fmt.Errorf("out dir must be absolute, got %q", outDir)
	}
	if groupGID < 0 {
		return fmt.Errorf("invalid group gid %d", groupGID)
	}
	crtPEM, keyPEM, _, err := FindLatestKeyPair(certDir, vaultHost, now)
	if err != nil {
		return err
	}
	cleanOut := filepath.Clean(outDir)
	if err := ensureRootOwnedDir(cleanOut, groupGID); err != nil {
		return err
	}
	syncedDir := filepath.Join(cleanOut, RelayCertSubdir)
	if err := ensureRootOwnedDir(syncedDir, groupGID); err != nil {
		return err
	}
	hostDir := filepath.Join(syncedDir, vaultHost)
	if err := ensureRootOwnedDir(hostDir, groupGID); err != nil {
		return err
	}
	if err := writeFileAtomic(hostDir, vaultHost+".crt", crtPEM, groupGID, 0o640); err != nil {
		return err
	}
	if err := writeFileAtomic(hostDir, vaultHost+".key", keyPEM, groupGID, 0o640); err != nil {
		return err
	}
	return nil
}

func parsePublicLeafCertPEM(data []byte) (*x509.Certificate, []byte, error) {
	rest := data
	var leaf *x509.Certificate
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) != 0 {
				return nil, nil, errors.New("certificate file contains trailing non-PEM data")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("refusing non-CERTIFICATE PEM block %q in public cert export", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !bytes.Equal(cert.Raw, block.Bytes) {
			return nil, nil, errors.New("certificate PEM does not contain canonical X.509 DER")
		}
		if leaf == nil {
			leaf = cert
		}
		rest = next
	}
	if leaf == nil {
		return nil, nil, errors.New("certificate file contains no CERTIFICATE block")
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	return leaf, leafPEM, nil
}

// FindLatestPublicLeafCert locates the active, non-expired public leaf certificate
// for host under certDir using os.OpenRoot. It never opens private key files and
// refuses any PEM file containing non-CERTIFICATE blocks.
func FindLatestPublicLeafCert(certDir, host string, now time.Time) (leafPEM []byte, err error) {
	if !filepath.IsAbs(certDir) {
		return nil, fmt.Errorf("cert dir must be absolute, got %q", certDir)
	}
	if !IsValidHostname(host) {
		return nil, fmt.Errorf("invalid hostname %q", host)
	}
	root, err := os.OpenRoot(filepath.Clean(certDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrCertNotFound
		}
		return nil, err
	}
	defer root.Close()

	top, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := top.ReadDir(-1)
	top.Close()
	if err != nil {
		return nil, err
	}

	found := false
	var bestPath string
	var bestNotAfter time.Time
	var bestModTime time.Time

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		sub := entry.Name()
		if sub == "" || sub == "." || sub == ".." || strings.ContainsAny(sub, `/\`) {
			continue
		}
		hostDir := filepath.Join(sub, host)
		hInfo, err := root.Lstat(hostDir)
		if err != nil || !hInfo.Mode().IsDir() {
			continue
		}
		cp := filepath.Join(hostDir, host+".crt")
		cBytes, cInfo, err := readRegularFromRoot(root, cp)
		if err != nil {
			continue
		}
		leaf, cleanPEM, err := parsePublicLeafCertPEM(cBytes)
		if err != nil {
			continue
		}
		if err := leaf.VerifyHostname(host); err != nil {
			continue
		}
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			continue
		}
		better := !found ||
			leaf.NotAfter.After(bestNotAfter) ||
			(leaf.NotAfter.Equal(bestNotAfter) && cInfo.ModTime().After(bestModTime)) ||
			(leaf.NotAfter.Equal(bestNotAfter) && cInfo.ModTime().Equal(bestModTime) && cp > bestPath)
		if better {
			found = true
			bestPath = cp
			leafPEM = cleanPEM
			bestNotAfter = leaf.NotAfter
			bestModTime = cInfo.ModTime()
		}
	}
	if !found {
		return nil, ErrCertNotFound
	}
	return leafPEM, nil
}

// ExportPublicCerts writes only the re-encoded public leaf certificates for
// vaultHost and uiHost to <outDir>/vault.crt and <outDir>/ui.crt with mode 0640
// owned by root:<proxyGID>. It never reads private keys.
func ExportPublicCerts(certDir, vaultHost, uiHost, outDir string, proxyGID int, now time.Time) error {
	if !filepath.IsAbs(outDir) {
		return fmt.Errorf("out dir must be absolute, got %q", outDir)
	}
	if proxyGID < 0 {
		return fmt.Errorf("invalid proxy gid %d", proxyGID)
	}
	vaultPEM, err := FindLatestPublicLeafCert(certDir, vaultHost, now)
	if err != nil {
		return err
	}
	uiPEM, err := FindLatestPublicLeafCert(certDir, uiHost, now)
	if err != nil {
		return err
	}
	cleanOut := filepath.Clean(outDir)
	if err := ensureRootOwnedDir(cleanOut, proxyGID); err != nil {
		return err
	}
	if err := writeFileAtomic(cleanOut, "vault.crt", vaultPEM, proxyGID, 0o640); err != nil {
		return err
	}
	if err := writeFileAtomic(cleanOut, "ui.crt", uiPEM, proxyGID, 0o640); err != nil {
		return err
	}
	return nil
}
