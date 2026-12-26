package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestParseTellsKindsApart: PEM by its label, and DER by its shape, each kind is read as
// itself; an EC or RSA key in its legacy form is read as the PKCS#8 of the same key.
func TestParseTellsKindsApart(t *testing.T) {
	root, rk := ca(t, ECDSAP256, "CN=r", 30)
	p8, _ := MarshalPrivateKey(rk)
	enc, _ := EncryptPrivateKey(p8, []byte("a passphrase"))
	pub, _ := MarshalPublicKey(rk.Public())
	req, _ := Request(root.Subject, SANs{}, rk, false)
	crl, _ := CRL(root, rk, nil, bigOne(), now, 1, false)

	for kind, der := range map[Kind][]byte{
		KindCertificate: root.Raw, KindPrivateKey: p8, KindEncryptedKey: enc,
		KindPublicKey: pub, KindRequest: req, KindCRL: crl,
	} {
		objs, err := Parse(der)
		if err != nil || len(objs) != 1 || objs[0].Kind != kind {
			t.Errorf("the DER of a %s read as %+v, %v", kind, objs, err)
		}

		objs, err = Parse(Object{kind, der}.PEM())
		if err != nil || len(objs) != 1 || objs[0].Kind != kind {
			t.Errorf("the PEM of a %s read as %+v, %v", kind, objs, err)
		}
	}

	sec1, _ := x509.MarshalECPrivateKey(rk.(*ecdsa.PrivateKey))

	objs, err := Parse(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}))
	if err != nil || objs[0].Kind != KindPrivateKey {
		t.Fatalf("a SEC 1 key: %+v %v", objs, err)
	}

	if k, err := ParsePrivateKey(objs[0].DER); err != nil || !SamePublicKey(k.Public(), rk.Public()) {
		t.Errorf("a SEC 1 key was not read as itself: %v", err)
	}

	legacy := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{
		"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00000000000000000000000000000000",
	}, Bytes: []byte("junk")})

	if _, err := Parse(legacy); err == nil || !strings.Contains(err.Error(), "MD5") {
		t.Errorf("a legacy encrypted PEM: %v, want a refusal naming MD5", err)
	}

	chain := append(Object{KindCertificate, root.Raw}.PEM(), Object{KindCertificate, root.Raw}.PEM()...)
	if objs, err := Parse(chain); err != nil || len(objs) != 2 {
		t.Errorf("a chain of two read as %d: %v", len(objs), err)
	}
}

// TestWriteKeepsKeys: a key in the clear is written 0600, and never over a file that is
// there unless forced; a certificate is replaced; a key in the clear is not printed to a
// terminal.
func TestWriteKeepsKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.pem")
	key := []Object{{KindPrivateKey, []byte("k")}}

	if err := Write(path, key, false, false); err != nil {
		t.Fatal(err)
	}

	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("the key was written %v", st.Mode().Perm())
	}

	if err := Write(path, key, false, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a second write over the key: %v", err)
	}

	if err := Write(path, []Object{{KindEncryptedKey, []byte("e")}}, false, false); err == nil {
		t.Error("an encrypted key replaced the key")
	}

	if err := Write(path, key, false, true); err != nil {
		t.Errorf("a forced write: %v", err)
	}

	pub := []Object{{KindPublicKey, []byte("p")}}
	if err := Write(path, pub, false, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a public key over a private key without --force: %v", err)
	}

	encPath := filepath.Join(dir, "ek.pem")
	enc := []Object{{KindEncryptedKey, []byte("e")}}
	if err := Write(encPath, enc, false, false); err != nil {
		t.Fatal(err)
	}

	if err := Write(encPath, pub, false, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a public key over an encrypted private key without --force: %v", err)
	}

	legacyPath := filepath.Join(dir, "legacy.pem")
	legacy := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{
		"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00000000000000000000000000000000",
	}, Bytes: []byte("junk")})
	if err := os.WriteFile(legacyPath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(legacyPath, pub, false, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a public key over a legacy encrypted PEM key without --force: %v", err)
	}

	p12Path := filepath.Join(dir, "bundle.p12")
	root, rk := ca(t, ECDSAP256, "CN=p12-root", 30)
	p12, err := EncodePKCS12(rk, []*x509.Certificate{root}, []byte("bundle passphrase"), "bundle")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p12Path, p12, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(p12Path, pub, false, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a public key over a PKCS#12 bundle without --force: %v", err)
	}

	opensshPath := filepath.Join(dir, "openssh.pem")
	openssh := pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte("opaque")})
	if err := os.WriteFile(opensshPath, openssh, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(opensshPath, pub, false, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a public key over an OPENSSH PRIVATE KEY without --force: %v", err)
	}

	spacedPath := filepath.Join(dir, "spaced-dek.pem")
	spaced := []byte("-----BEGIN UNKNOWN-----\nProc-Type: 4,ENCRYPTED\nDEK-Info : AES-256-CBC,00000000000000000000000000000000\n\nAAAA\n-----END UNKNOWN-----\n")
	if err := os.WriteFile(spacedPath, spaced, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(spacedPath, pub, false, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a public key over a spaced DEK-Info PEM without --force: %v", err)
	}

	truncPath := filepath.Join(dir, "truncated-key.pem")
	trunc := []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF\n")
	if err := os.WriteFile(truncPath, trunc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(truncPath, pub, false, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a public key over a truncated ENCRYPTED PRIVATE KEY PEM without --force: %v", err)
	}

	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		permPath := filepath.Join(dir, "unreadable.pem")
		if err := os.WriteFile(permPath, key[0].PEM(), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(permPath, 0o600) })
		if err := Write(permPath, pub, false, false); err == nil || !strings.Contains(err.Error(), "--force") {
			t.Errorf("a public key over a 0000-mode file without --force: %v", err)
		}
	}

	if err := Write(path, pub, false, true); err != nil {
		t.Errorf("a forced public key write over a private key: %v", err)
	}

	cert := filepath.Join(dir, "c.pem")
	for range 2 {
		if err := Write(cert, []Object{{KindCertificate, []byte("c")}}, false, false); err != nil {
			t.Errorf("a certificate: %v", err)
		}
	}

	wantFiles := 8
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		wantFiles = 9
	}
	if entries, _ := os.ReadDir(dir); len(entries) != wantFiles {
		t.Errorf("the writes left %d files, want the %d named", len(entries), wantFiles)
	}

	was := StdoutIsTerminal
	StdoutIsTerminal = func() bool { return true }

	defer func() { StdoutIsTerminal = was }()

	if err := Write("-", key, false, false); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Errorf("a key to a terminal: %v", err)
	}
}

func TestFromPEMClearsBlockBytes(t *testing.T) {
	_, rk := ca(t, ECDSAP256, "CN=clear-test", 30)
	sec1, err := x509.MarshalECPrivateKey(rk.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	p8, err := MarshalPrivateKey(rk)
	if err != nil {
		t.Fatal(err)
	}

	isZero := func(b []byte) bool {
		return bytes.Equal(b, make([]byte, len(b)))
	}

	t.Run("legacy encrypted error clears block.Bytes", func(t *testing.T) {
		raw := []byte("secret-bytes")
		block := &pem.Block{
			Type:    "EC PRIVATE KEY",
			Headers: map[string]string{"DEK-Info": "AES-256-CBC,00000000000000000000000000000000"},
			Bytes:   raw,
		}
		if _, err := fromPEM(block); err == nil {
			t.Fatal("expected error for legacy encrypted PEM")
		}
		if !isZero(raw) {
			t.Errorf("block.Bytes was not cleared on legacy encrypted error: %x", raw)
		}
	})

	t.Run("unknown block type error clears block.Bytes", func(t *testing.T) {
		raw := []byte("unknown-secret")
		block := &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: raw}
		if _, err := fromPEM(block); err == nil {
			t.Fatal("expected error for unknown PEM block")
		}
		if !isZero(raw) {
			t.Errorf("block.Bytes was not cleared on unknown block error: %x", raw)
		}
	})

	t.Run("legacy key parse error clears block.Bytes", func(t *testing.T) {
		raw := []byte("not-a-valid-sec1-key")
		block := &pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}
		if _, err := fromPEM(block); err == nil {
			t.Fatal("expected error for invalid SEC 1 key")
		}
		if !isZero(raw) {
			t.Errorf("block.Bytes was not cleared on legacy key parse error: %x", raw)
		}
	})

	t.Run("legacy key conversion clears block.Bytes and keeps DER", func(t *testing.T) {
		raw := bytes.Clone(sec1)
		block := &pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}
		obj, err := fromPEM(block)
		if err != nil {
			t.Fatalf("fromPEM(SEC 1): %v", err)
		}
		if !isZero(raw) {
			t.Errorf("block.Bytes was not cleared after legacy key conversion")
		}
		if k, err := ParsePrivateKey(obj.DER); err != nil || !SamePublicKey(k.Public(), rk.Public()) {
			t.Fatalf("converted legacy key invalid: %v", err)
		}
	})

	t.Run("direct return does not clear aliased block.Bytes", func(t *testing.T) {
		raw := bytes.Clone(p8)
		block := &pem.Block{Type: string(KindPrivateKey), Bytes: raw}
		obj, err := fromPEM(block)
		if err != nil {
			t.Fatalf("fromPEM(PRIVATE KEY): %v", err)
		}
		if isZero(obj.DER) || !bytes.Equal(obj.DER, p8) {
			t.Fatalf("returned Object.DER was unexpectedly altered")
		}
	})
}
