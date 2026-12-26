package cli

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/pki"
	"github.com/veil-net/conflux/internal/pki/tlsprobe"
	"github.com/veil-net/conflux/internal/ui"
)

// certIn runs conflux cert in dir, failing the test unless it exits want.
func certIn(t *testing.T, dir string, want int, args ...string) (stdout, stderr string) {
	t.Helper()

	t.Chdir(dir)

	stdout, stderr, code := capture(t, append([]string{"cert"}, args...)...)
	if code != want {
		t.Fatalf("conflux cert %s exited %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, want, stdout, stderr)
	}

	return stdout, stderr
}

// TestACertificateAuthorityEndToEnd: an encrypted ML-DSA-87 root, an ML-DSA-65 server under
// it, verified for its name, purpose and post-quantum chain; revoked, it fails with exit 3;
// a key matches its certificate and not another's.
func TestACertificateAuthorityEndToEnd(t *testing.T) {
	dir := t.TempDir()

	t.Setenv("ROOT_PASS", "the root's passphrase")

	certIn(t, dir, ExitOK, "genkey", "--encrypt", "--passphrase-env", "ROOT_PASS", "--out", "root.key")
	certIn(t, dir, ExitOK, "selfsign", "--key", "root.key", "--passphrase-env", "ROOT_PASS",
		"--subject", "CN=Test Root,O=Conflux", "--out", "root.pem")
	certIn(t, dir, ExitOK, "genkey", "--alg", "ml-dsa-65", "--out", "server.key")

	_, stderr := certIn(t, dir, ExitOK, "req", "--key", "server.key", "--subject", "CN=server.test", "--out", "server.csr")
	if !strings.Contains(stderr, "names server.test, its CN") {
		t.Errorf("a request with no --san did not say it took the CN: %s", stderr)
	}

	certIn(t, dir, ExitOK, "sign", "--csr", "server.csr", "--ca", "root.pem", "--ca-key", "root.key",
		"--passphrase-env", "ROOT_PASS", "--days", "30", "--out", "server.pem")

	out, _ := certIn(t, dir, ExitOK, "verify", "server.pem", "--ca", "root.pem", "--name", "server.test",
		"--purpose", "server", "--require-pq")
	if !strings.Contains(out, "Valid") || !strings.Contains(out, "authentication  pqc") {
		t.Errorf("verify said:\n%s", out)
	}

	certIn(t, dir, ExitCheckFailed, "verify", "server.pem", "--ca", "root.pem", "--name", "other.test")
	certIn(t, dir, ExitCheckFailed, "verify", "server.pem", "--ca", "root.pem", "--purpose", "client")
	certIn(t, dir, ExitOK, "match", "server.key", "server.pem")
	certIn(t, dir, ExitCheckFailed, "match", "root.key", "server.pem", "--passphrase-env", "ROOT_PASS")

	js, _ := certIn(t, dir, ExitOK, "show", "--json", "server.pem")

	var shown []struct {
		Serial string `json:"serial"`
		Key    struct{ Algorithm, Class string }
	}

	if err := json.Unmarshal([]byte(js), &shown); err != nil || len(shown) != 1 || shown[0].Key.Algorithm != "ML-DSA-65" {
		t.Fatalf("show --json: %v\n%s", err, js)
	}

	certIn(t, dir, ExitOK, "crl", "--ca", "root.pem", "--ca-key", "root.key", "--passphrase-env", "ROOT_PASS",
		"--revoke", shown[0].Serial+":keyCompromise", "--out", "root.crl")

	out, _ = certIn(t, dir, ExitCheckFailed, "verify", "server.pem", "--ca", "root.pem", "--crl", "root.crl")
	if !strings.Contains(out, "revoked (keyCompromise") {
		t.Errorf("a revoked certificate's verify said:\n%s", out)
	}

	certIn(t, dir, ExitOK, "crl", "--ca", "root.pem", "--ca-key", "root.key", "--passphrase-env", "ROOT_PASS",
		"--from", "root.crl", "--out", "root2.crl")

	out, _ = certIn(t, dir, ExitOK, "show", "root2.crl")
	if !strings.Contains(out, "revoked         1") {
		t.Errorf("--from did not carry the revocation:\n%s", out)
	}
}

// TestCRLRefusesHoldAndDuplicates: cert crl refuses a --from CRL carrying certificateHold
// and refuses duplicate serials across --from and --revoke.
func TestCRLRefusesHoldAndDuplicates(t *testing.T) {
	dir := t.TempDir()

	certIn(t, dir, ExitOK, "genkey", "--alg", "ecdsa-p256", "--out", "root.key")
	certIn(t, dir, ExitOK, "selfsign", "--key", "root.key", "--subject", "CN=CRL Root", "--out", "root.pem")

	// Duplicate serials in --revoke flags.
	certIn(t, dir, ExitError, "crl", "--ca", "root.pem", "--ca-key", "root.key",
		"--revoke", "01", "--revoke", "01", "--out", "dup1.crl")

	// Build a valid CRL carrying serial 01, then try to revoke 01 again via --from + --revoke.
	certIn(t, dir, ExitOK, "crl", "--ca", "root.pem", "--ca-key", "root.key",
		"--revoke", "01", "--out", "base.crl")
	certIn(t, dir, ExitError, "crl", "--ca", "root.pem", "--ca-key", "root.key",
		"--from", "base.crl", "--revoke", "01", "--out", "dup2.crl")

	// Build a CRL directly via crypto/x509 carrying certificateHold (6) and pass as --from.
	issuers, err := loadCerts(filepath.Join(dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := loadKey(t.Context(), filepath.Join(dir, "root.key"), passFlags{file: new(string), env: new(string)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	holdDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now,
		NextUpdate: now.AddDate(0, 0, 7),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber:   big.NewInt(2),
			RevocationTime: now,
			ReasonCode:     6,
		}},
	}, issuers[0], k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hold.crl"), pki.Object{Kind: pki.KindCRL, DER: holdDER}.PEM(), 0o644); err != nil {
		t.Fatal(err)
	}

	certIn(t, dir, ExitError, "crl", "--ca", "root.pem", "--ca-key", "root.key",
		"--from", "hold.crl", "--out", "out.crl")

	// Malformed colon-separated serial must be refused rather than silently collapsing to 0x16.
	certIn(t, dir, ExitError, "crl", "--ca", "root.pem", "--ca-key", "root.key",
		"--revoke", "01:6", "--out", "bad-serial.crl")
}

// TestCRLValidatesNumberAndDaysBeforeLoadingKey: a negative --number or out-of-range --days is
// refused before loading the CA key (which on an encrypted key prompts for a passphrase).
func TestCRLValidatesNumberAndDaysBeforeLoadingKey(t *testing.T) {
	dir := t.TempDir()

	certIn(t, dir, ExitOK, "genkey", "--alg", "ecdsa-p256", "--out", "root.key")
	certIn(t, dir, ExitOK, "selfsign", "--key", "root.key", "--subject", "CN=CRL Root", "--out", "root.pem")

	_, errOut := certIn(t, dir, ExitError, "crl", "--ca", "root.pem", "--ca-key", "missing.key",
		"--number", "-1", "--out", "neg.crl")
	if !strings.Contains(errOut, "--number") {
		t.Errorf("negative --number should fail before loading missing.key; got: %s", errOut)
	}

	_, errOut = certIn(t, dir, ExitError, "crl", "--ca", "root.pem", "--ca-key", "missing.key",
		"--days", "0", "--out", "zero.crl")
	if !strings.Contains(errOut, "validity") {
		t.Errorf("--days 0 should fail before loading missing.key; got: %s", errOut)
	}
}

// TestKeysAreKept: a key is never written over without --force, nor printed in the clear, and
// a passphrase is asked of nobody when there is no terminal -- it says where one comes from.
func TestKeysAreKept(t *testing.T) {
	dir := t.TempDir()

	certIn(t, dir, ExitOK, "genkey", "--alg", "ed25519", "--out", "k.pem")

	before, _ := os.ReadFile(filepath.Join(dir, "k.pem"))

	_, stderr := certIn(t, dir, ExitError, "genkey", "--alg", "ed25519", "--out", "k.pem")
	if !strings.Contains(stderr, "--force") {
		t.Errorf("a second genkey over the key said: %s", stderr)
	}

	if after, _ := os.ReadFile(filepath.Join(dir, "k.pem")); string(after) != string(before) {
		t.Error("the key was replaced")
	}

	certIn(t, dir, ExitOK, "genkey", "--alg", "ed25519", "--out", "k.pem", "--force")

	was := ui.OpenTerminal
	ui.OpenTerminal = func() (*os.File, error) { return nil, os.ErrNotExist }

	t.Cleanup(func() { ui.OpenTerminal = was })

	_, stderr = certIn(t, dir, ExitError, "genkey", "--encrypt", "--out", "e.pem")
	if !strings.Contains(stderr, "--passphrase-file or --passphrase-env") {
		t.Errorf("an encrypted genkey with no terminal said: %s", stderr)
	}

	if _, err := os.Stat(filepath.Join(dir, "e.pem")); !os.IsNotExist(err) {
		t.Errorf("a key was written with no passphrase to encrypt it: %v", err)
	}

	out, _ := certIn(t, dir, ExitOK, "convert", "k.pem", "--pubout", "-")
	if !strings.Contains(out, "BEGIN PUBLIC KEY") || strings.Contains(out, "PRIVATE") {
		t.Errorf("--pubout - wrote:\n%s", out)
	}

	// genkey --out and --pubout naming the same path (directly, via ./ alias, or via symlink).
	_, stderr = certIn(t, dir, ExitError, "genkey", "--alg", "ed25519", "--out", "same.pem", "--pubout", "same.pem")
	if !strings.Contains(stderr, "--pubout") {
		t.Errorf("genkey with identical --out and --pubout said: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "same.pem")); !os.IsNotExist(err) {
		t.Errorf("genkey wrote same.pem despite matching --pubout: %v", err)
	}

	_, stderr = certIn(t, dir, ExitError, "genkey", "--alg", "ed25519", "--out", "same2.pem", "--pubout", "./same2.pem")
	if !strings.Contains(stderr, "--pubout") {
		t.Errorf("genkey with ./ alias --pubout said: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "same2.pem")); !os.IsNotExist(err) {
		t.Errorf("genkey wrote same2.pem despite ./ alias --pubout: %v", err)
	}

	link := filepath.Join(dir, "k-link.pem")
	if err := os.Symlink(filepath.Join(dir, "k.pem"), link); err == nil {
		beforeK, _ := os.ReadFile(filepath.Join(dir, "k.pem"))
		_, stderr = certIn(t, dir, ExitError, "genkey", "--alg", "ed25519", "--out", "k.pem", "--pubout", "k-link.pem", "--force")
		if !strings.Contains(stderr, "--pubout") {
			t.Errorf("genkey with symlink --pubout said: %s", stderr)
		}
		if afterK, _ := os.ReadFile(filepath.Join(dir, "k.pem")); string(afterK) != string(beforeK) {
			t.Error("genkey overwrote k.pem despite symlink --pubout")
		}
	}

	// convert --pubout refusing to overwrite k.pem or another private key without --force.
	beforeK, _ := os.ReadFile(filepath.Join(dir, "k.pem"))
	_, stderr = certIn(t, dir, ExitError, "convert", "k.pem", "--pubout", "k.pem")
	if !strings.Contains(stderr, "--force") {
		t.Errorf("convert --pubout over k.pem said: %s", stderr)
	}
	if afterK, _ := os.ReadFile(filepath.Join(dir, "k.pem")); string(afterK) != string(beforeK) {
		t.Error("convert --pubout overwrote k.pem without --force")
	}

	certIn(t, dir, ExitOK, "genkey", "--alg", "ed25519", "--out", "other.pem")
	beforeOther, _ := os.ReadFile(filepath.Join(dir, "other.pem"))
	_, stderr = certIn(t, dir, ExitError, "convert", "k.pem", "--pubout", "other.pem")
	if !strings.Contains(stderr, "--force") {
		t.Errorf("convert --pubout over other.pem without --force said: %s", stderr)
	}
	if afterOther, _ := os.ReadFile(filepath.Join(dir, "other.pem")); string(afterOther) != string(beforeOther) {
		t.Error("convert --pubout overwrote other.pem without --force")
	}

	certIn(t, dir, ExitOK, "convert", "k.pem", "--pubout", "other.pem", "--force")
	if afterOther, _ := os.ReadFile(filepath.Join(dir, "other.pem")); !strings.Contains(string(afterOther), "BEGIN PUBLIC KEY") {
		t.Errorf("convert --pubout --force wrote:\n%s", afterOther)
	}

	// Dir symlink collision for non-existent file.
	realSub := filepath.Join(dir, "real-sub")
	if err := os.Mkdir(realSub, 0o700); err != nil {
		t.Fatal(err)
	}
	subLink := filepath.Join(dir, "sub-link")
	if err := os.Symlink(realSub, subLink); err == nil {
		_, stderr = certIn(t, dir, ExitError, "genkey", "--alg", "ed25519", "--out", filepath.Join("real-sub", "fresh.pem"), "--pubout", filepath.Join("sub-link", "fresh.pem"))
		if !strings.Contains(stderr, "--pubout") {
			t.Errorf("genkey with dir-symlink --pubout said: %s", stderr)
		}
		if _, err := os.Stat(filepath.Join(realSub, "fresh.pem")); !os.IsNotExist(err) {
			t.Errorf("genkey wrote real-sub/fresh.pem despite dir-symlink --pubout: %v", err)
		}
	}

	// Dangling symlink collision for non-existent target.
	dangling := filepath.Join(dir, "dangling-link.pem")
	if err := os.Symlink(filepath.Join(dir, "dangling-target.pem"), dangling); err == nil {
		_, stderr = certIn(t, dir, ExitError, "genkey", "--alg", "ed25519", "--out", "dangling-target.pem", "--pubout", "dangling-link.pem")
		if !strings.Contains(stderr, "--pubout") {
			t.Errorf("genkey with dangling-symlink --pubout said: %s", stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, "dangling-target.pem")); !os.IsNotExist(err) {
			t.Errorf("genkey wrote dangling-target.pem despite dangling-symlink --pubout: %v", err)
		}
	}

	// Symlink followed by .. resolves the symlink before collapsing ..
	otherNested := filepath.Join(dir, "other", "nested")
	if err := os.MkdirAll(otherNested, 0o700); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(dir, "dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(subDir, "a")
	if err := os.Symlink(otherNested, dirLink); err == nil {
		outRel := filepath.FromSlash("dir/a/../fresh.pem")
		pubRel := filepath.FromSlash("other/fresh.pem")
		_, stderr = certIn(t, dir, ExitError, "genkey", "--alg", "ed25519", "--out", outRel, "--pubout", pubRel, "--force")
		if !strings.Contains(stderr, "--pubout") {
			t.Errorf("genkey with symlink/.. --out and --pubout said: %s", stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, "other", "fresh.pem")); !os.IsNotExist(err) {
			t.Errorf("genkey wrote other/fresh.pem despite symlink/.. collision: %v", err)
		}
	}

	// Distinct existing files are never reported as the same path on any OS
	// (including those differing only in case on case-sensitive filesystems).
	da := filepath.Join(dir, "distinct-a.pem")
	db := filepath.Join(dir, "distinct-b.pem")
	if err := os.WriteFile(da, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	if samePath(da, db) {
		t.Errorf("samePath reported distinct existing files %s and %s as the same", da, db)
	}

	f1 := filepath.Join(dir, "distinct.pem")
	f2 := filepath.Join(dir, "DISTINCT.PEM")
	if err := os.WriteFile(f1, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := os.OpenFile(f2, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		_, werr := f.Write([]byte("b"))
		cerr := f.Close()
		if werr != nil {
			t.Fatal(werr)
		}
		if cerr != nil {
			t.Fatal(cerr)
		}
		if samePath(f1, f2) {
			t.Errorf("samePath reported distinct existing files %s and %s as the same", f1, f2)
		}
	} else if !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}

	// genkey --out new.pem --pubout other-key.pem: refused without --force leaving no new.pem; succeeds with --force.
	certIn(t, dir, ExitOK, "genkey", "--alg", "ed25519", "--out", "other-key.pem")
	beforeOtherKey, _ := os.ReadFile(filepath.Join(dir, "other-key.pem"))
	_, stderr = certIn(t, dir, ExitError, "genkey", "--alg", "ed25519", "--out", "new.pem", "--pubout", "other-key.pem")
	if !strings.Contains(stderr, "--force") {
		t.Errorf("genkey --pubout over existing key without --force said: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "new.pem")); !os.IsNotExist(err) {
		t.Errorf("genkey left new.pem behind after refusing --pubout over existing key: %v", err)
	}
	if afterOtherKey, _ := os.ReadFile(filepath.Join(dir, "other-key.pem")); string(afterOtherKey) != string(beforeOtherKey) {
		t.Error("genkey overwrote other-key.pem without --force")
	}

	certIn(t, dir, ExitOK, "genkey", "--alg", "ed25519", "--out", "new.pem", "--pubout", "other-key.pem", "--force")
	if afterOtherKey, _ := os.ReadFile(filepath.Join(dir, "other-key.pem")); !strings.Contains(string(afterOtherKey), "BEGIN PUBLIC KEY") {
		t.Errorf("genkey --pubout --force wrote:\n%s", afterOtherKey)
	}
}

// TestRefusesUnapprovedEncryptionBeforePassphrasePrompt: an unapproved encrypted key or
// PKCS#12 bundle is refused with the OpenSSL re-encrypt/rewrite line before asking for a
// passphrase (even with no terminal and no passphrase flag).
func TestRefusesUnapprovedEncryptionBeforePassphrasePrompt(t *testing.T) {
	dir := t.TempDir()

	was := ui.OpenTerminal
	ui.OpenTerminal = func() (*os.File, error) { return nil, os.ErrNotExist }
	t.Cleanup(func() { ui.OpenTerminal = was })

	// 1. Unapproved EncryptedPrivateKeyInfo (PBES1 OID 1.2.840.113549.1.5.3).
	badKeyDER, err := asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}{
		Algo: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 3}},
		Data: make([]byte, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.key"), pki.Object{Kind: pki.KindEncryptedKey, DER: badKeyDER}.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}

	_, stderr := certIn(t, dir, ExitError, "convert", "bad.key", "--decrypt", "--out", "out.key")
	if !strings.Contains(stderr, "openssl pkey") {
		t.Errorf("unapproved encrypted key with no terminal said:\n%s\nwant OpenSSL re-encrypt hint", stderr)
	}

	// 2. Unapproved PKCS#12 bundle (PKCS#12's own SHA-1 MAC 1.3.14.3.2.26).
	emptyAuthSafe, err := asn1.Marshal([]byte{0x30, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	badP12DER, err := asn1.Marshal(struct {
		Version  int
		AuthSafe struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue `asn1:"explicit,tag:0"`
		}
		MacData struct {
			Mac struct {
				Algorithm pkix.AlgorithmIdentifier
				Digest    []byte
			}
			Salt       []byte
			Iterations int
		}
	}{
		Version: 3,
		AuthSafe: struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue `asn1:"explicit,tag:0"`
		}{
			ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1},
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: emptyAuthSafe},
		},
		MacData: struct {
			Mac struct {
				Algorithm pkix.AlgorithmIdentifier
				Digest    []byte
			}
			Salt       []byte
			Iterations int
		}{
			Mac: struct {
				Algorithm pkix.AlgorithmIdentifier
				Digest    []byte
			}{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, Parameters: asn1.NullRawValue},
				Digest:    make([]byte, 20),
			},
			Salt:       make([]byte, 8),
			Iterations: 2048,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.p12"), badP12DER, 0o600); err != nil {
		t.Fatal(err)
	}

	_, stderr = certIn(t, dir, ExitError, "p12", "import", "bad.p12", "--key-out", "k.pem", "--cert-out", "c.pem")
	if !strings.Contains(stderr, "openssl pkcs12") {
		t.Errorf("unapproved PKCS#12 bundle with no terminal said:\n%s\nwant OpenSSL rewrite hint", stderr)
	}
}

// TestConvertRoundTrips: a key encrypted and decrypted again is the same key, DER and PEM.
func TestConvertRoundTrips(t *testing.T) {
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "pass"), []byte("convert passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	certIn(t, dir, ExitOK, "genkey", "--alg", "ecdsa-p384", "--out", "k.pem")
	certIn(t, dir, ExitOK, "convert", "k.pem", "--encrypt", "--new-passphrase-file", "pass", "--to", "der", "--out", "k.der")
	certIn(t, dir, ExitOK, "convert", "k.der", "--decrypt", "--passphrase-file", "pass", "--out", "k2.pem")
	certIn(t, dir, ExitOK, "match", "k.pem", "k2.pem")

	_, stderr := certIn(t, dir, ExitError, "convert", "k.der", "--decrypt", "--passphrase-file", "k.pem", "--out", "k3.pem")
	if !strings.Contains(stderr, "passphrase does not open") {
		t.Errorf("a wrong passphrase said: %s", stderr)
	}

	out, _ := certIn(t, dir, ExitOK, "fingerprint", "--spki", "k.pem", "k2.pem")
	lines := strings.Split(strings.TrimSpace(out), "\n")

	if len(lines) != 2 || strings.Fields(lines[0])[1] != strings.Fields(lines[1])[1] {
		t.Errorf("the two keys' fingerprints differ:\n%s", out)
	}
}

// TestCertRefusesUsageMistakes: an unknown command, a missing flag and a stray argument
// are usage errors; --path-len outside a CA is refused.
func TestCertRefusesUsageMistakes(t *testing.T) {
	dir := t.TempDir()

	certIn(t, dir, ExitUsage, "frobnicate")
	certIn(t, dir, ExitOK, "genkey", "-h")
	certIn(t, dir, ExitError, "genkey")
	certIn(t, dir, ExitUsage, "genkey", "--out", "k.pem", "stray")
	certIn(t, dir, ExitOK, "genkey", "--alg", "ed25519", "--out", "k.pem")

	_, stderr := certIn(t, dir, ExitError, "selfsign", "--key", "k.pem", "--subject", "CN=x", "--profile", "client", "--path-len", "1")
	if !strings.Contains(stderr, "--path-len") {
		t.Errorf("--path-len on a client said: %s", stderr)
	}

	if _, stderr := certIn(t, dir, ExitError, "fingerprint", "--alg", "sha1", "k.pem"); !strings.Contains(stderr, "FIPS 140-3") {
		t.Errorf("a SHA-1 fingerprint said: %s", stderr)
	}
}

// pqServer makes, in dir, an ML-DSA root and a server chain for server.test under it.
func pqServer(t *testing.T, dir string) {
	t.Helper()

	certIn(t, dir, ExitOK, "genkey", "--out", "root.key")
	certIn(t, dir, ExitOK, "selfsign", "--key", "root.key", "--subject", "CN=TLS Root", "--out", "root.pem")
	certIn(t, dir, ExitOK, "genkey", "--alg", "ml-dsa-65", "--out", "server.key")
	certIn(t, dir, ExitOK, "req", "--key", "server.key", "--subject", "CN=server.test", "--san", "server.test", "--out", "server.csr")
	certIn(t, dir, ExitOK, "sign", "--csr", "server.csr", "--ca", "root.pem", "--ca-key", "root.key", "--days", "5",
		"--bundle", "--out", "chain.pem")
}

// freeAddr is a loopback address nothing listens on, for a server told where to listen.
func freeAddr(t *testing.T) string {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer l.Close()

	return l.Addr().String()
}

// TestServeAnswersAndReports: cert serve --once answers one FIPS 140-3 mode client over a
// hybrid group with its ML-DSA chain, reports what the client offered as JSON, and exits 0.
func TestServeAnswersAndReports(t *testing.T) {
	dir := t.TempDir()
	pqServer(t, dir)

	addr := freeAddr(t)

	out, errBuf := captureUI(t)

	serveCtx, cancelServe := context.WithCancel(t.Context())
	code := make(chan int, 1)

	go func() {
		code <- runCertServe(serveCtx, []string{"--cert", filepath.Join(dir, "chain.pem"), "--key", filepath.Join(dir, "server.key"),
			"--listen", addr, "--once", "--json"})
	}()

	waited := false
	t.Cleanup(func() {
		cancelServe()
		if !waited {
			<-code
		}
	})

	root, _ := loadCerts(filepath.Join(dir, "root.pem"))

	var (
		r   tlsprobe.Report
		err error
	)

	for range 50 {
		if r, err = tlsprobe.Probe(t.Context(), tlsprobe.Options{Address: addr, ServerName: "server.test", Roots: root}); err == nil {
			break
		}

		time.Sleep(100 * time.Millisecond)
	}

	if err != nil {
		t.Fatal(err)
	}

	waited = true
	if c := <-code; c != ExitOK {
		t.Fatalf("serve exited %d: %s", c, errBuf.String())
	}

	if !r.Chain.Valid || r.Chain.Authentication != pki.ClassPQC || r.GroupClass != pki.ClassHybrid {
		t.Errorf("the probe found %+v", r)
	}

	var seen tlsprobe.Seen
	if err := json.Unmarshal(out.Bytes(), &seen); err != nil || seen.Version != "TLS 1.3" || seen.Signature != "ML-DSA-65" {
		t.Errorf("serve reported %s (%v)", out.String(), err)
	}
}

// startTestTLSServer starts tlsprobe.Serve on 127.0.0.1:0 for the given cert chain and key.
func startTestTLSServer(t *testing.T, chainPath, keyPath string) (string, []*x509.Certificate) {
	t.Helper()

	chain, err := loadCerts(chainPath)
	if err != nil {
		t.Fatal(err)
	}

	key, err := loadKey(t.Context(), keyPath, passFlags{file: new(string), env: new(string)})
	if err != nil {
		t.Fatal(err)
	}

	cert := tls.Certificate{PrivateKey: key, Leaf: chain[0]}
	for _, c := range chain {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() {
		_ = tlsprobe.Serve(ctx, tlsprobe.ServeOptions{Listener: l, Cert: cert}, func(tlsprobe.Seen) {})
		close(done)
	}()

	t.Cleanup(func() { cancel(); <-done })

	return l.Addr().String(), chain
}

// TestProbeSaysWhatItFound: against a server of its chain, cert probe exits 0 and says the
// handshake is post-quantum both ways; trusting another root, it exits 3 saying why; with
// --require-pq-kex and classical groups, 3; with nothing listening, 1.
func TestProbeSaysWhatItFound(t *testing.T) {
	dir := t.TempDir()
	pqServer(t, dir)

	addr, chain := startTestTLSServer(t, filepath.Join(dir, "chain.pem"), filepath.Join(dir, "server.key"))

	out, _ := certIn(t, dir, ExitOK, "probe", addr, "--name", "server.test", "--ca", "root.pem", "--require-pq")
	if !strings.Contains(out, "post-quantum    key exchange yes; authentication yes") ||
		!strings.Contains(out, "certificate     CN=server.test, issued by ") ||
		!strings.Contains(out, "valid "+chain[0].NotBefore.UTC().Format(time.DateOnly)+" to "+chain[0].NotAfter.UTC().Format(time.DateOnly)+"\n") {
		t.Errorf("probe said:\n%s", out)
	}

	certIn(t, dir, ExitOK, "genkey", "--out", "other.key")
	certIn(t, dir, ExitOK, "selfsign", "--key", "other.key", "--subject", "CN=Other", "--out", "other.pem")

	out, _ = certIn(t, dir, ExitCheckFailed, "probe", addr, "--name", "server.test", "--ca", "other.pem")
	if !strings.Contains(out, "not verified") {
		t.Errorf("probe against another root said:\n%s", out)
	}

	out, _ = certIn(t, dir, ExitCheckFailed, "probe", addr, "--name", "server.test", "--ca", "root.pem",
		"--groups", "classical", "--require-pq-kex")
	if !strings.Contains(out, "the key exchange is classical") {
		t.Errorf("probe --require-pq-kex over classical groups said:\n%s", out)
	}

	certIn(t, dir, ExitError, "probe", freeAddr(t), "--timeout", "2s")
}

// TestAManagedCAEndToEnd: a CA with an ML-DSA-87 root and an ML-DSA-65 issuing CA issues a
// server certificate that a FIPS 140-3 mode client reaches over a hybrid group with
// authentication pqc throughout; revoked, verify against the CA's lists fails it with 3; an
// ECDSA leaf from the same CA is classical; list says all of it.
func TestAManagedCAEndToEnd(t *testing.T) {
	dir := t.TempDir()

	t.Setenv("CA_PASS", "the managed CA's passphrase")

	certIn(t, dir, ExitOK, "ca", "init", "ca", "--name", "E2E", "--intermediate", "--passphrase-env", "CA_PASS")

	for _, f := range []string{"ca/root.key", "ca/intermediate.key"} {
		if b, _ := os.ReadFile(filepath.Join(dir, f)); !strings.Contains(string(b), "ENCRYPTED PRIVATE KEY") {
			t.Errorf("%s is not encrypted", f)
		}
	}

	certIn(t, dir, ExitOK, "genkey", "--alg", "ml-dsa-65", "--out", "server.key")
	certIn(t, dir, ExitOK, "req", "--key", "server.key", "--subject", "CN=server.test", "--out", "server.csr")

	_, stderr := certIn(t, dir, ExitOK, "ca", "issue", "ca", "--csr", "server.csr", "--bundle", "--passphrase-env", "CA_PASS", "--out", "server.pem")
	if !strings.Contains(stderr, "recorded in ca") {
		t.Errorf("issue said: %s", stderr)
	}

	addr, chain := startTestTLSServer(t, filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if len(chain) != 2 || chain[1].Subject.CommonName != "E2E Issuing CA" {
		t.Fatalf("the bundle is %d certificates", len(chain))
	}

	js, _ := certIn(t, dir, ExitOK, "probe", addr, "--name", "server.test", "--ca", "ca/root.pem", "--groups", "pq", "--require-pq", "--json")

	var r tlsprobe.Report
	if err := json.Unmarshal([]byte(js), &r); err != nil || r.Version != "TLS 1.3" || r.GroupClass != pki.ClassHybrid ||
		r.Signature != "ML-DSA-65" || r.Chain.Authentication != pki.ClassPQC || len(r.Chain.Chain) != 3 ||
		r.Leaf.Serial != pki.FormatSerial(chain[0].SerialNumber) || !r.Leaf.NotAfter.Equal(chain[0].NotAfter) {
		t.Errorf("probe found %+v (%v)", r, err)
	}

	certIn(t, dir, ExitOK, "verify", "server.pem", "--ca", "ca/root.pem", "--crl", "ca/crl.pem", "--crl", "ca/root.crl", "--require-pq")

	serial := pki.FormatSerial(chain[0].SerialNumber)
	certIn(t, dir, ExitOK, "ca", "revoke", "ca", serial, "--reason", "keyCompromise", "--passphrase-env", "CA_PASS")
	certIn(t, dir, ExitCheckFailed, "verify", "server.pem", "--ca", "ca/root.pem", "--crl", "ca/crl.pem", "--crl", "ca/root.crl")
	certIn(t, dir, ExitError, "ca", "revoke", "ca", serial, "--passphrase-env", "CA_PASS")

	certIn(t, dir, ExitOK, "genkey", "--alg", "ecdsa-p256", "--out", "ec.key")
	certIn(t, dir, ExitOK, "req", "--key", "ec.key", "--subject", "CN=ec.test", "--out", "ec.csr")
	certIn(t, dir, ExitOK, "ca", "issue", "ca", "--csr", "ec.csr", "--bundle", "--passphrase-env", "CA_PASS", "--out", "ec.pem")

	out, _ := certIn(t, dir, ExitOK, "verify", "ec.pem", "--ca", "ca/root.pem")
	if !strings.Contains(out, "authentication  classical") {
		t.Errorf("an ECDSA leaf's verify said:\n%s", out)
	}

	certIn(t, dir, ExitCheckFailed, "verify", "ec.pem", "--ca", "ca/root.pem", "--require-pq")
	certIn(t, dir, ExitOK, "ca", "crl", "ca", "--passphrase-env", "CA_PASS")

	js, _ = certIn(t, dir, ExitOK, "ca", "list", "ca", "--json")

	var list []struct{ Serial, Status, Reason, Subject string }
	if err := json.Unmarshal([]byte(js), &list); err != nil || len(list) != 2 {
		t.Fatalf("list: %v\n%s", err, js)
	}

	for _, e := range list {
		if (e.Subject == "CN=server.test") != (e.Status == "revoked" && e.Reason == "keyCompromise") {
			t.Errorf("list says %+v", e)
		}
	}

	certIn(t, dir, ExitError, "ca", "init", "ca", "--name", "Again", "--no-encrypt")
}

// TestPKCS12ExportAndImport: a key, its certificate and its chain go into a bundle and come
// back out the same; --in takes them in one PEM, as `openssl pkcs12 -nodes` writes them; a
// wrong passphrase is refused, and a key is not written over.
func TestPKCS12ExportAndImport(t *testing.T) {
	dir := t.TempDir()
	pqServer(t, dir)

	if err := os.WriteFile(filepath.Join(dir, "p12pass"), []byte("the bundle's passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	certIn(t, dir, ExitOK, "p12", "export", "--key", "server.key", "--cert", "chain.pem", "--out", "s.p12", "--p12-passphrase-file", "p12pass")
	certIn(t, dir, ExitOK, "p12", "import", "s.p12", "--key-out", "k2.pem", "--cert-out", "c2.pem", "--chain-out", "chain2.pem",
		"--p12-passphrase-file", "p12pass")
	certIn(t, dir, ExitOK, "match", "k2.pem", "c2.pem")
	certIn(t, dir, ExitOK, "verify", "c2.pem", "--untrusted", "chain2.pem", "--ca", "root.pem", "--name", "server.test", "--require-pq")

	_, stderr := certIn(t, dir, ExitError, "p12", "import", "s.p12", "--key-out", "k3.pem", "--cert-out", "c3.pem",
		"--p12-passphrase-file", "server.csr")
	if !strings.Contains(stderr, "does not open") {
		t.Errorf("a wrong passphrase said: %s", stderr)
	}

	certIn(t, dir, ExitError, "p12", "import", "s.p12", "--key-out", "k2.pem", "--cert-out", "c2.pem", "--p12-passphrase-file", "p12pass")

	key, _ := os.ReadFile(filepath.Join(dir, "server.key"))
	chain, _ := os.ReadFile(filepath.Join(dir, "chain.pem"))

	if err := os.WriteFile(filepath.Join(dir, "all.pem"), append(chain, key...), 0o600); err != nil {
		t.Fatal(err)
	}

	certIn(t, dir, ExitOK, "p12", "export", "--in", "all.pem", "--out", "t.p12", "--p12-passphrase-file", "p12pass")
	certIn(t, dir, ExitOK, "p12", "import", "t.p12", "--key-out", "k4.pem", "--cert-out", "c4.pem", "--encrypt", "--p12-passphrase-file", "p12pass")

	if b, _ := os.ReadFile(filepath.Join(dir, "k4.pem")); !strings.Contains(string(b), "ENCRYPTED PRIVATE KEY") {
		t.Error("--encrypt wrote the key in the clear")
	}

	if _, stderr := certIn(t, dir, ExitError, "show", "t.p12"); !strings.Contains(stderr, "p12 import") {
		t.Errorf("show of a bundle said: %s", stderr)
	}

	// --out - writes the binary bundle to stdout rather than creating a file named "-".
	out, _ := certIn(t, dir, ExitOK, "p12", "export", "--in", "all.pem", "--out", "-", "--p12-passphrase-file", "p12pass")
	if len(out) == 0 {
		t.Error("p12 export --out - wrote nothing to stdout")
	}

	if _, err := os.Stat(filepath.Join(dir, "-")); !os.IsNotExist(err) {
		t.Errorf("p12 export --out - created a literal '-' file")
	}

	// --pubout contradicts --encrypt and --decrypt.
	if _, stderr := certIn(t, dir, ExitError, "convert", "k4.pem", "--pubout", "pub.pem", "--encrypt"); !strings.Contains(stderr, "--pubout") {
		t.Errorf("convert --pubout --encrypt said: %s", stderr)
	}
}

// TestPKCS12ExportPreservesChainOrder: when the leaf certificate is not first in the
// input PEM, shifting it to index 0 preserves the remaining chain order ([caA, caB, leaf]
// becomes [leaf, caA, caB] rather than swapping to [leaf, caB, caA]).
func TestPKCS12ExportPreservesChainOrder(t *testing.T) {
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "p12pass"), []byte("the bundle's passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	certIn(t, dir, ExitOK, "genkey", "--out", "ca-a.key")
	certIn(t, dir, ExitOK, "selfsign", "--key", "ca-a.key", "--subject", "CN=CA A", "--out", "ca-a.pem")
	certIn(t, dir, ExitOK, "genkey", "--out", "ca-b.key")
	certIn(t, dir, ExitOK, "selfsign", "--key", "ca-b.key", "--subject", "CN=CA B", "--out", "ca-b.pem")
	certIn(t, dir, ExitOK, "genkey", "--alg", "ml-dsa-65", "--out", "leaf.key")
	certIn(t, dir, ExitOK, "req", "--key", "leaf.key", "--subject", "CN=leaf.test", "--out", "leaf.csr")
	certIn(t, dir, ExitOK, "sign", "--csr", "leaf.csr", "--ca", "ca-a.pem", "--ca-key", "ca-a.key", "--days", "5", "--out", "leaf.pem")

	var combined []byte
	for _, name := range []string{"ca-a.pem", "ca-b.pem", "leaf.pem", "leaf.key"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		combined = append(combined, b...)
	}

	if err := os.WriteFile(filepath.Join(dir, "all.pem"), combined, 0o600); err != nil {
		t.Fatal(err)
	}

	certIn(t, dir, ExitOK, "p12", "export", "--in", "all.pem", "--out", "ordered.p12", "--p12-passphrase-file", "p12pass")

	der, err := os.ReadFile(filepath.Join(dir, "ordered.p12"))
	if err != nil {
		t.Fatal(err)
	}

	_, certs, err := pki.DecodePKCS12(der, []byte("the bundle's passphrase"))
	if err != nil {
		t.Fatalf("DecodePKCS12: %v", err)
	}

	want := []string{"leaf.test", "CA A", "CA B"}
	if len(certs) != len(want) {
		t.Fatalf("got %d certs, want %d", len(certs), len(want))
	}

	for i, w := range want {
		if got := certs[i].Subject.CommonName; got != w {
			t.Errorf("cert[%d].CN = %q, want %q (full order: %q, %q, %q)",
				i, got, w, certs[0].Subject.CommonName, certs[1].Subject.CommonName, certs[2].Subject.CommonName)
		}
	}
}

// TestPassphraseFlagsRequireEncryption: passing a passphrase flag without --encrypt
// (or beside --no-encrypt) must fail rather than silently writing keys in the clear.
func TestPassphraseFlagsRequireEncryption(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("a-long-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, stderr := certIn(t, dir, ExitError, "genkey", "--out", "plain.key", "--passphrase-file", pw); !strings.Contains(stderr, "--encrypt") {
		t.Errorf("genkey with --passphrase-file and no --encrypt said: %s", stderr)
	}

	t.Setenv("CONFLUX_TEST_PW", "a-long-passphrase")
	if _, stderr := certIn(t, dir, ExitError, "genkey", "--out", "plain.key", "--passphrase-env", "CONFLUX_TEST_PW"); !strings.Contains(stderr, "--encrypt") {
		t.Errorf("genkey with --passphrase-env and no --encrypt said: %s", stderr)
	}

	if _, err := os.Stat(filepath.Join(dir, "plain.key")); !os.IsNotExist(err) {
		t.Error("genkey wrote plain.key in the clear despite --passphrase-file without --encrypt")
	}

	certIn(t, dir, ExitOK, "genkey", "--out", "src.key")

	if _, stderr := certIn(t, dir, ExitError, "convert", "src.key", "--out", "out.key", "--new-passphrase-file", pw); !strings.Contains(stderr, "--encrypt") {
		t.Errorf("convert with --new-passphrase-file and no --encrypt said: %s", stderr)
	}

	if _, stderr := certIn(t, dir, ExitError, "convert", "src.key", "--out", "out.key", "--new-passphrase-env", "CONFLUX_TEST_PW"); !strings.Contains(stderr, "--encrypt") {
		t.Errorf("convert with --new-passphrase-env and no --encrypt said: %s", stderr)
	}

	if _, stderr := certIn(t, dir, ExitError, "ca", "init", filepath.Join(dir, "ca"), "--name", "Test", "--no-encrypt", "--passphrase-file", pw); !strings.Contains(stderr, "--no-encrypt") {
		t.Errorf("ca init with --no-encrypt and --passphrase-file said: %s", stderr)
	}

	if _, stderr := certIn(t, dir, ExitError, "ca", "init", filepath.Join(dir, "ca"), "--name", "Test", "--no-encrypt", "--passphrase-env", "CONFLUX_TEST_PW"); !strings.Contains(stderr, "--no-encrypt") {
		t.Errorf("ca init with --no-encrypt and --passphrase-env said: %s", stderr)
	}
}

func TestResolvePathForWindowsTargets(t *testing.T) {
	dir := t.TempDir()
	realDir := dir
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		realDir = r
	}
	dCwd := filepath.Join(realDir, "d-cwd")

	isSep := func(b byte) bool {
		return b == '/' || b == '\\'
	}
	hasPrefixFold := func(s, prefix string) bool {
		if len(s) < len(prefix) {
			return false
		}
		for i := range len(prefix) {
			if isSep(prefix[i]) {
				if !isSep(s[i]) {
					return false
				}
			} else if !strings.EqualFold(s[i:i+1], prefix[i:i+1]) {
				return false
			}
		}
		return len(s) == len(prefix) || isSep(s[len(prefix)])
	}
	uncLen := func(s string, prefixLen int) int {
		count := 0
		for i := prefixLen; i < len(s); i++ {
			if isSep(s[i]) {
				count++
				if count == 2 {
					return i
				}
			}
		}
		return len(s)
	}
	validVol := func(p string, n int) string {
		for rest := p[:n]; rest != ""; {
			i := strings.IndexAny(rest, `\/`)
			part := rest
			if i >= 0 {
				part, rest = rest[:i], rest[i+1:]
			} else {
				rest = ""
			}
			if part == ".." {
				return ""
			}
		}
		return p[:n]
	}
	volName := func(p string) string {
		switch {
		case len(p) >= 2 && p[1] == ':':
			return p[:2]
		case len(p) == 0 || !isSep(p[0]):
			return ""
		case hasPrefixFold(p, `\\.`) || hasPrefixFold(p, `\\?`) || hasPrefixFold(p, `\??`):
			if len(p) == 3 {
				return p
			}
			if hasPrefixFold(p[4:], "UNC") {
				return validVol(p, uncLen(p, len(`\\.\UNC\`)))
			}
			i := strings.IndexAny(p[4:], `\/`)
			if i < 0 {
				return validVol(p, len(p))
			}
			return validVol(p, 4+i)
		case len(p) >= 2 && isSep(p[1]):
			return validVol(p, uncLen(p, 2))
		default:
			return ""
		}
	}
	driveCwd := func(vol string) (string, error) {
		if vol == "D:" {
			return dCwd, nil
		}
		return "", errors.New("unexpected volume " + vol)
	}
	sep := string(filepath.Separator)

	// 1. Symlink targeting a Windows drive-root-relative path (\other\fresh.pem).
	rootLink := filepath.Join(dir, "root-link")
	if err := os.Symlink(`\other\fresh.pem`, rootLink); err != nil {
		t.Fatal(err)
	}
	wantRoot := filepath.Clean(volName(realDir) + sep + filepath.Join("other", "fresh.pem"))
	if got := resolvePathFor(rootLink, volName, driveCwd, isSep, sep); got != wantRoot {
		t.Errorf("resolvePathFor(root-relative symlink) = %q, want %q", got, wantRoot)
	}

	// 2. Symlink targeting a Windows drive-relative path (D:fresh.pem).
	// On Windows, CreateSymbolicLinkW expands drive-relative symlink targets against the
	// process's D: cwd at creation time, so os.Readlink returns an already-absolute path
	// rather than "D:fresh.pem". Sections 3 and 4 below still test driveCwd on Windows.
	wantDrive := filepath.Join(dCwd, "fresh.pem")
	if runtime.GOOS != "windows" {
		driveLink := filepath.Join(dir, "drive-link")
		if err := os.Symlink(`D:fresh.pem`, driveLink); err != nil {
			t.Fatal(err)
		}
		if got := resolvePathFor(driveLink, volName, driveCwd, isSep, sep); got != wantDrive {
			t.Errorf("resolvePathFor(drive-relative symlink) = %q, want %q", got, wantDrive)
		}
	}

	// 3. Initial raw drive-relative and drive-root-relative paths.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	wantRawRoot := filepath.Clean(volName(wd) + sep + filepath.Join("other", "fresh.pem"))
	if got := resolvePathFor(`D:fresh.pem`, volName, driveCwd, isSep, sep); got != wantDrive {
		t.Errorf("resolvePathFor(raw drive-relative) = %q, want %q", got, wantDrive)
	}
	if got := resolvePathFor(`\other\fresh.pem`, volName, driveCwd, isSep, sep); got != wantRawRoot {
		t.Errorf("resolvePathFor(raw root-relative) = %q, want %q", got, wantRawRoot)
	}

	// 4. Windows volume semantics for resolvePathAnchor.
	winCwd := func(vol string) (string, error) {
		if vol == "D:" {
			return `D:\sub`, nil
		}
		if vol == "E:" {
			return `E:\`, nil
		}
		return "", errors.New("unexpected volume " + vol)
	}
	noDriveCwd := func(string) (string, error) {
		return "", errors.New("driveCwd must not be called for non-drive volume")
	}
	for _, p := range []string{
		`\\server\..\foo`,
		`\\?\..\foo`,
		`\??\..\foo`,
		`\\.\UNC\server\..\foo`,
	} {
		cur, rest, anchored, err := resolvePathAnchor(p, "C:", volName, noDriveCwd, isSep, `\`)
		if err != nil || cur != `C:\` || rest != p || !anchored {
			t.Errorf("resolvePathAnchor(%q, %q) = (%q, %q, %v, %v), want (%q, %q, true, nil)",
				p, "C:", cur, rest, anchored, err, `C:\`, p)
		}
	}
	for _, tc := range []struct {
		p, baseVol   string
		wantCur      string
		wantRest     string
		wantAnchored bool
		wantErr      bool
		cwdFn        func(string) (string, error)
	}{
		{p: `\other\fresh.pem`, baseVol: "D:", wantCur: `D:\`, wantRest: `\other\fresh.pem`, wantAnchored: true, cwdFn: winCwd},
		{p: `D:fresh.pem`, baseVol: "C:", wantCur: `D:\`, wantRest: `\sub\fresh.pem`, wantAnchored: true, cwdFn: winCwd},
		{p: `D:`, baseVol: "C:", wantCur: `D:\`, wantRest: `\sub`, wantAnchored: true, cwdFn: winCwd},
		{p: `E:fresh.pem`, baseVol: "C:", wantCur: `E:\`, wantRest: `\fresh.pem`, wantAnchored: true, cwdFn: winCwd},
		{p: `D:\abs\fresh.pem`, baseVol: "C:", wantCur: `D:\`, wantRest: `\abs\fresh.pem`, wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\server\share`, baseVol: "C:", wantCur: `\\server\share\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\server\share\dir`, baseVol: "C:", wantCur: `\\server\share\`, wantRest: `\dir`, wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\server\`, baseVol: "C:", wantCur: `\\server\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\?\C:`, baseVol: "C:", wantCur: `\\?\C:\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\?\C:\dir`, baseVol: "C:", wantCur: `\\?\C:\`, wantRest: `\dir`, wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\?\\dir`, baseVol: "C:", wantCur: `\\?\`, wantRest: `\dir`, wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\?\UNC\server\share`, baseVol: "C:", wantCur: `\\?\UNC\server\share\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\?\UNC\server\`, baseVol: "C:", wantCur: `\\?\UNC\server\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\?\UNC\server\\dir`, baseVol: "C:", wantCur: `\\?\UNC\server\`, wantRest: `\dir`, wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\.\NUL`, baseVol: "C:", wantCur: `\\.\NUL\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\.`, baseVol: "C:", wantCur: `\\.\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\.\`, baseVol: "C:", wantCur: `\\.\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\?`, baseVol: "C:", wantCur: `\\?\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\\?\`, baseVol: "C:", wantCur: `\\?\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\??`, baseVol: "C:", wantCur: `\??\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\??\`, baseVol: "C:", wantCur: `\??\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\??\C:`, baseVol: "C:", wantCur: `\??\C:\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `\??\C:\dir`, baseVol: "C:", wantCur: `\??\C:\`, wantRest: `\dir`, wantAnchored: true, cwdFn: noDriveCwd},
		{p: `//?/C:`, baseVol: "C:", wantCur: `//?/C:\`, wantRest: "", wantAnchored: true, cwdFn: noDriveCwd},
		{p: `rel\fresh.pem`, baseVol: "C:", wantAnchored: false, cwdFn: winCwd},
		{p: `Z:fresh.pem`, baseVol: "C:", wantErr: true, cwdFn: winCwd},
	} {
		cur, rest, anchored, err := resolvePathAnchor(tc.p, tc.baseVol, volName, tc.cwdFn, isSep, `\`)
		if (err != nil) != tc.wantErr {
			t.Errorf("resolvePathAnchor(%q, %q) err = %v, wantErr %v", tc.p, tc.baseVol, err, tc.wantErr)
			continue
		}
		if err != nil {
			continue
		}
		if cur != tc.wantCur || rest != tc.wantRest || anchored != tc.wantAnchored {
			t.Errorf("resolvePathAnchor(%q, %q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.p, tc.baseVol, cur, rest, anchored, tc.wantCur, tc.wantRest, tc.wantAnchored)
		}
	}
}
