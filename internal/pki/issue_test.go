package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)

func mustName(t *testing.T, s string) Template {
	t.Helper()

	n, err := ParseName(s)
	if err != nil {
		t.Fatal(err)
	}

	return Template{Subject: n, Days: 365, PathLen: -1}
}

func mustKey(t *testing.T, a Alg) crypto.Signer {
	t.Helper()

	k, err := a.Generate()
	if err != nil {
		t.Fatal(err)
	}

	return k
}

func mustParse(t *testing.T, der []byte, err error) *x509.Certificate {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}

	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// ca is a self-signed CA of alg.
func ca(t *testing.T, alg Alg, name string, days int) (*x509.Certificate, crypto.Signer) {
	t.Helper()

	k := mustKey(t, alg)
	tm := mustName(t, name)
	tm.Profile, tm.Days = ProfileCA, days

	der, err := Issue(tm, k.Public(), nil, k, now)

	return mustParse(t, der, err), k
}

func leaf(t *testing.T, alg Alg, p Profile, issuer *x509.Certificate, key crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()

	k := mustKey(t, alg)
	tm := mustName(t, "CN=host.example")
	tm.Profile, tm.Days = p, 30

	if err := tm.SANs.AddSAN("host.example"); err != nil {
		t.Fatal(err)
	}

	der, err := Issue(tm, k.Public(), issuer, key, now)

	return mustParse(t, der, err), k
}

// TestEveryAlgorithmIssuesAndVerifies: a CA of each algorithm issues a server certificate of
// each, which verifies for its name and purpose, signed with the algorithm the issuer's key
// pairs with, and is classed pqc exactly when the leaf key and its signature are ML-DSA.
func TestEveryAlgorithmIssuesAndVerifies(t *testing.T) {
	for _, ia := range Algs {
		root, rk := ca(t, ia, "CN=Root "+string(ia), 3650)

		for _, la := range []Alg{MLDSA65, ECDSAP256, RSA2048, Ed25519} {
			c, _ := leaf(t, la, ProfileServer, root, rk)

			r := Verify(c, VerifyOptions{Roots: []*x509.Certificate{root}, Purpose: PurposeServer, Name: "host.example", At: now})
			if !r.Valid {
				t.Errorf("%s under %s: %s", la, ia, r.Problem)

				continue
			}

			want := ClassClassical
			if strings.HasPrefix(string(ia), "ml-dsa") && strings.HasPrefix(string(la), "ml-dsa") {
				want = ClassPQC
			}

			if r.Authentication != want {
				t.Errorf("%s under %s: authentication %s, want %s", la, ia, r.Authentication, want)
			}

			wantSig, _ := SignatureAlgorithm(rk.Public(), false)
			if c.SignatureAlgorithm != wantSig {
				t.Errorf("%s under %s: signed %s, want %s", la, ia, c.SignatureAlgorithm, wantSig)
			}
		}
	}
}

// TestProfiles: each profile's usages are its own, and the leaf's validity starts five
// minutes back and its SKI is RFC 7093's.
func TestProfiles(t *testing.T) {
	root, rk := ca(t, MLDSA87, "CN=Root", 3650)

	if !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 || root.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Errorf("the ca profile gave IsCA %v, key usage %v", root.IsCA, root.KeyUsage)
	}

	for p, want := range map[Profile][]x509.ExtKeyUsage{
		ProfileServer:       {x509.ExtKeyUsageServerAuth},
		ProfileClient:       {x509.ExtKeyUsageClientAuth},
		ProfileServerClient: {x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	} {
		c, k := leaf(t, MLDSA65, p, root, rk)

		if c.IsCA || len(c.ExtKeyUsage) != len(want) || c.ExtKeyUsage[0] != want[0] {
			t.Errorf("%s: IsCA %v, ext key usage %v, want %v", p, c.IsCA, c.ExtKeyUsage, want)
		}

		if c.KeyUsage != x509.KeyUsageDigitalSignature {
			t.Errorf("%s: key usage %v", p, c.KeyUsage)
		}

		if !c.NotBefore.Equal(now.Add(-Backdate)) {
			t.Errorf("%s: not before %s, want %s", p, c.NotBefore, now.Add(-Backdate))
		}

		if ski, _ := SubjectKeyID(k.Public()); string(c.SubjectKeyId) != string(ski) || len(ski) != 20 {
			t.Errorf("%s: SKI %x, want %x", p, c.SubjectKeyId, ski)
		}

		if string(c.AuthorityKeyId) != string(root.SubjectKeyId) {
			t.Errorf("%s: AKI %x is not the root's SKI %x", p, c.AuthorityKeyId, root.SubjectKeyId)
		}
	}

	rsaLeaf, _ := leaf(t, RSA2048, ProfileServer, root, rk)
	if rsaLeaf.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Errorf("an RSA server's key usage is %v", rsaLeaf.KeyUsage)
	}

	r := Verify(rsaLeaf, VerifyOptions{Roots: []*x509.Certificate{root}, Purpose: PurposeClient, At: now})
	if r.Valid {
		t.Error("a server certificate verified for client authentication")
	}
}

// TestIssuingRefuses: what would make a certificate nothing trusts is refused before it is
// signed.
func TestIssuingRefuses(t *testing.T) {
	root, rk := ca(t, ECDSAP256, "CN=Root", 100)
	server, sk := leaf(t, ECDSAP256, ProfileServer, root, rk)
	other := mustKey(t, ECDSAP256)

	tm := mustName(t, "CN=x")
	tm.Profile = ProfileClient

	for _, c := range []struct {
		name   string
		tm     Template
		issuer *x509.Certificate
		key    crypto.Signer
		says   string
	}{
		{"an issuer that is no CA", tm, server, sk, "not a CA"},
		{"a key that is not the issuer's", tm, root, other, "not the one"},
		{"outliving the issuer", func() Template { t := tm; t.Days = 1000; return t }(), root, rk, "outlive"},
		{"a server with no name", func() Template { t := tm; t.Profile = ProfileServer; return t }(), root, rk, "--san"},
		{"no days", func() Template { t := tm; t.Days = 0; return t }(), root, rk, "a day"},
	} {
		if _, err := Issue(c.tm, mustKey(t, MLDSA44).Public(), c.issuer, c.key, now); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want a refusal saying %q", c.name, err, c.says)
		}
	}

	if _, err := Issue(tm, other.Public(), nil, rk, now); err == nil {
		t.Error("a self-signed certificate of another key than the signer's was made")
	}

	// An issuer with pathLenConstraint 0 cannot issue another CA.
	ik := mustKey(t, ECDSAP256)
	itm := mustName(t, "CN=PathLenZero")
	itm.Profile, itm.Days, itm.PathLen = ProfileCA, 50, 0
	ider, err := Issue(itm, ik.Public(), root, rk, now)
	pathZero := mustParse(t, ider, err)

	subTM := mustName(t, "CN=SubCA")
	subTM.Profile, subTM.Days, subTM.PathLen = ProfileCA, 10, -1
	if _, err := Issue(subTM, mustKey(t, ECDSAP256).Public(), pathZero, ik, now); err == nil || !strings.Contains(err.Error(), "pathLen") {
		t.Errorf("CA issued under pathLen 0 issuer = %v, want pathLen refusal", err)
	}
}

// TestRevocation: a revoked leaf fails verification, naming its reason; a list out of date
// fails it too; a list from no issuer in the chain is noted and not used; an intermediate's
// list is checked against the intermediate it names.
func TestRevocation(t *testing.T) {
	root, rk := ca(t, MLDSA87, "CN=Root", 3650)

	ik := mustKey(t, MLDSA65)
	itm := mustName(t, "CN=Intermediate")
	itm.Profile, itm.Days, itm.PathLen = ProfileCA, 1000, 0
	ider, err := Issue(itm, ik.Public(), root, rk, now)
	inter := mustParse(t, ider, err)

	c, _ := leaf(t, MLDSA65, ProfileServer, inter, ik)

	crl := func(issuer *x509.Certificate, key crypto.Signer, at time.Time, revoked ...Revoked) *x509.RevocationList {
		der, err := CRL(issuer, key, revoked, big.NewInt(1), at, 7, false)
		if err != nil {
			t.Fatal(err)
		}

		l, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}

		return l
	}

	opts := func(crls ...*x509.RevocationList) VerifyOptions {
		return VerifyOptions{Roots: []*x509.Certificate{root}, Intermediates: []*x509.Certificate{inter}, CRLs: crls, At: now.Add(time.Hour)}
	}

	if r := Verify(c, opts(crl(inter, ik, now), crl(root, rk, now))); !r.Valid || len(r.Revocation) != 2 ||
		r.Revocation[0].Status != "good" || r.Revocation[1].Status != "good" || r.Authentication != ClassPQC {
		t.Errorf("an unrevoked chain: %+v", r)
	}

	r := Verify(c, opts(crl(inter, ik, now, Revoked{c.SerialNumber, 1, now})))
	if r.Valid || !strings.Contains(r.Problem, "revoked (keyCompromise") || r.Revocation[0].Status != "revoked" {
		t.Errorf("a revoked leaf: %+v", r)
	}

	r = Verify(c, opts(crl(root, rk, now, Revoked{inter.SerialNumber, 2, now})))
	if r.Valid || !strings.Contains(r.Problem, "Intermediate is revoked") {
		t.Errorf("a revoked intermediate: %+v", r)
	}

	if r := Verify(c, opts(crl(inter, ik, now.Add(-30*24*time.Hour)))); r.Valid || !strings.Contains(r.Problem, "valid from") {
		t.Errorf("a list out of date: %+v", r)
	}

	stranger, sk := ca(t, MLDSA44, "CN=Stranger", 100)
	if r := Verify(c, opts(crl(stranger, sk, now))); !r.Valid || len(r.Notes) != 1 || r.Revocation[0].Status != "not checked" {
		t.Errorf("a stranger's list: %+v", r)
	}

	// Two CRLs from the same issuer: both must be inspected, neither falsely reported as
	// unused/unverified, and the reported CRL number must belong to the revoking CRL in either order.
	crlNum := func(num *big.Int, revoked ...Revoked) *x509.RevocationList {
		der, err := CRL(inter, ik, revoked, num, now, 7, false)
		if err != nil {
			t.Fatal(err)
		}

		l, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}

		return l
	}

	r = Verify(c, opts(crlNum(big.NewInt(1)), crlNum(big.NewInt(2), Revoked{c.SerialNumber, 1, now})))
	if r.Valid || len(r.Notes) != 0 || r.Revocation[0].Status != "revoked" || r.Revocation[0].Number != "2" {
		t.Errorf("two CRLs [clean#1, revoking#2]: valid=%v notes=%v check=%+v", r.Valid, r.Notes, r.Revocation[0])
	}

	r = Verify(c, opts(crlNum(big.NewInt(1), Revoked{c.SerialNumber, 1, now}), crlNum(big.NewInt(2))))
	if r.Valid || len(r.Notes) != 0 || r.Revocation[0].Status != "revoked" || r.Revocation[0].Number != "1" {
		t.Errorf("two CRLs [revoking#1, clean#2]: valid=%v notes=%v check=%+v", r.Valid, r.Notes, r.Revocation[0])
	}

	// SignatureAlgorithm must reject unsupported key parameters (e.g. P-224).
	if alg, err := SignatureAlgorithm(&ecdsa.PublicKey{Curve: elliptic.P224()}, false); err == nil {
		t.Errorf("SignatureAlgorithm(P-224) = %v, nil; want error", alg)
	}

	if _, err := ParseReason("certificateHold"); err == nil {
		t.Error("certificateHold was accepted")
	}
}

// TestRequests: a request carries its subject and names to the certificate exactly, and one
// whose signature does not verify is refused.
func TestRequests(t *testing.T) {
	root, rk := ca(t, MLDSA87, "CN=Root", 3650)
	k := mustKey(t, MLDSA65)

	name, _ := ParseName("/C=AU/O=Example/CN=svc.example")

	var sans SANs
	_ = sans.AddSAN("svc.example")
	_ = sans.AddSAN("10.0.0.1")

	der, err := Request(name, sans, k, false)
	if err != nil {
		t.Fatal(err)
	}

	csr, _ := x509.ParseCertificateRequest(der)

	rawSubject, got, err := FromRequest(csr)
	if err != nil {
		t.Fatal(err)
	}

	tm := Template{RawSubject: rawSubject, SANs: got, Profile: ProfileServer, Days: 30, PathLen: -1}

	cder, err := Issue(tm, csr.PublicKey, root, rk, now)
	c := mustParse(t, cder, err)
	if string(c.RawSubject) != string(csr.RawSubject) || c.Subject.String() != "CN=svc.example,O=Example,C=AU" ||
		len(c.IPAddresses) != 1 || c.DNSNames[0] != "svc.example" {
		t.Errorf("the certificate's subject %s, names %v %v", c.Subject, c.DNSNames, c.IPAddresses)
	}

	der[len(der)-1] ^= 1
	if bad, err := x509.ParseCertificateRequest(der); err == nil {
		if _, _, err := FromRequest(bad); err == nil {
			t.Error("a request with a broken signature was accepted")
		}
	}

	// Extra extensions in a CSR (e.g. BasicConstraints CA=true or a custom OID) are dropped:
	// a request contributes only its subject and SANs.
	customOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 99}
	bcVal, _ := asn1.Marshal(struct {
		IsCA bool `asn1:"optional"`
	}{IsCA: true})
	extCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  name,
		DNSNames: []string{"svc.example"},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: bcVal},
			{Id: customOID, Value: []byte("drop-me")},
		},
	}, k)
	if err != nil {
		t.Fatal(err)
	}
	extCSR, err := x509.ParseCertificateRequest(extCSRDER)
	if err != nil {
		t.Fatal(err)
	}
	rawSub, gotSANs, err := FromRequest(extCSR)
	if err != nil {
		t.Fatal(err)
	}
	cder2, err := Issue(Template{RawSubject: rawSub, SANs: gotSANs, Profile: ProfileServer, Days: 30, PathLen: -1}, extCSR.PublicKey, root, rk, now)
	c2 := mustParse(t, cder2, err)
	if c2.IsCA {
		t.Error("CSR BasicConstraints CA=true leaked into issued server certificate")
	}
	for _, ext := range c2.Extensions {
		if ext.Id.Equal(customOID) {
			t.Error("CSR custom ExtraExtension leaked into issued certificate")
		}
	}
}

// TestNames: both ways of writing a subject encode the same, most general first; escapes
// hold; and a SAN's type is taken from its shape.
func TestNames(t *testing.T) {
	a, _ := ParseName("/C=AU/O=Ex\\/ample/CN=host")
	b, _ := ParseName("CN=host, O=Ex/ample, C=AU")

	if a.String() != b.String() || a.String() != "CN=host,O=Ex/ample,C=AU" {
		t.Errorf("%q and %q", a, b)
	}

	if _, err := ParseName("CN=x,C=Australia"); err == nil {
		t.Error("a three-letter country was accepted")
	}

	if _, err := ParseName("XX=y"); err == nil {
		t.Error("an unknown attribute was accepted")
	}

	var s SANs
	for _, v := range []string{"a.example", "*.b.example", "192.0.2.1", "2001:db8::1", "me@example.com", "spiffe://x/y", "DNS:c.example"} {
		if err := s.AddSAN(v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}

	if len(s.DNS) != 3 || len(s.IP) != 2 || len(s.Email) != 1 || len(s.URI) != 1 {
		t.Errorf("%+v", s)
	}

	for _, bad := range []string{"*.example", "a..b", "-a.b", "IP:300.1.1.1", "a_b.example", "me@example.com(comment)", "me@example.com\t", "<me@example.com>"} {
		if err := s.AddSAN(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func bigOne() *big.Int { return big.NewInt(1) }

// TestValidityDaysOverflow: validity periods beyond 106,751 days (int64 time.Duration limit)
// compute NotAfter and NextUpdate accurately without wrapping, while days past X.509's year
// 9999 GeneralizedTime limit are rejected.
func TestValidityDaysOverflow(t *testing.T) {
	k := mustKey(t, ECDSAP256)
	base := now.UTC().Truncate(time.Second)

	for _, days := range []int{150000, 220000} {
		want := base.AddDate(0, 0, days)

		tm := mustName(t, "CN=LongCA")
		tm.Profile, tm.Days = ProfileCA, days
		der, err := Issue(tm, k.Public(), nil, k, now)
		if err != nil {
			t.Fatalf("Issue(%d days): %v", days, err)
		}
		c := mustParse(t, der, nil)
		if !c.NotAfter.Equal(want) {
			t.Errorf("Issue(%d days): NotAfter = %s, want %s", days, c.NotAfter, want)
		}

		shown, err := Show(Object{KindCertificate, der}, now)
		if err != nil {
			t.Fatalf("Show(%d days): %v", days, err)
		}
		wantStatus := fmt.Sprintf("valid, %dd left", days)
		if shown.Status != wantStatus {
			t.Errorf("Show(%d days): Status = %q, want %q", days, shown.Status, wantStatus)
		}

		leaf := mustName(t, "CN=too-long.test")
		leaf.Profile, leaf.Days = ProfileServer, days+1
		_ = leaf.SANs.AddSAN("too-long.test")
		wantErr := fmt.Sprintf("issue it for %d days or fewer", days)
		if _, err := Issue(leaf, k.Public(), c, k, now); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("Issue(%d+1 days under %d-day issuer): err = %v, want substring %q", days, days, err, wantErr)
		}

		cder, err := CRL(c, k, nil, bigOne(), now, days, false)
		if err != nil {
			t.Fatalf("CRL(%d days): %v", days, err)
		}
		l, err := x509.ParseRevocationList(cder)
		if err != nil {
			t.Fatalf("ParseRevocationList(%d days): %v", days, err)
		}
		if !l.NextUpdate.Equal(want) {
			t.Errorf("CRL(%d days): NextUpdate = %s, want %s", days, l.NextUpdate, want)
		}
	}

	root, rk := ca(t, ECDSAP256, "CN=Root", 3650)
	for _, days := range []int{3_000_000, math.MaxInt} {
		tm := mustName(t, "CN=TooFar")
		tm.Profile, tm.Days = ProfileCA, days
		if _, err := Issue(tm, rk.Public(), nil, rk, now); err == nil {
			t.Errorf("Issue(%d days) succeeded past year 9999", days)
		}
		if _, err := CRL(root, rk, nil, bigOne(), now, days, false); err == nil {
			t.Errorf("CRL(%d days) succeeded past year 9999", days)
		}
	}
}

// TestCRLValidation: CRL refuses nil/non-positive serials and unapproved or unknown
// revocation reason codes (including certificateHold and removeFromCRL).
func TestCRLValidation(t *testing.T) {
	root, rk := ca(t, ECDSAP256, "CN=Root", 3650)

	cases := []struct {
		name  string
		entry Revoked
	}{
		{"nil serial", Revoked{Serial: nil, Reason: 0, At: now}},
		{"zero serial", Revoked{Serial: big.NewInt(0), Reason: 0, At: now}},
		{"negative serial", Revoked{Serial: big.NewInt(-5), Reason: 0, At: now}},
		{"certificateHold", Revoked{Serial: bigOne(), Reason: 6, At: now}},
		{"removeFromCRL", Revoked{Serial: bigOne(), Reason: 8, At: now}},
		{"unknown reason 7", Revoked{Serial: bigOne(), Reason: 7, At: now}},
		{"negative reason", Revoked{Serial: bigOne(), Reason: -1, At: now}},
	}

	for _, tc := range cases {
		if _, err := CRL(root, rk, []Revoked{tc.entry}, bigOne(), now, 7, false); err == nil {
			t.Errorf("%s: CRL succeeded, want error", tc.name)
		}
	}
}

func TestParseSerial(t *testing.T) {
	valid := map[string]string{
		"123":      "123",
		"0x123":    "123",
		"0X123":    "123",
		"01:ab":    "1ab",
		"01:AB:ff": "1abff",
	}
	for in, wantHex := range valid {
		got, err := ParseSerial(in)
		if err != nil {
			t.Errorf("ParseSerial(%q) unexpected error: %v", in, err)
			continue
		}
		if got.Text(16) != wantHex {
			t.Errorf("ParseSerial(%q) = %s, want %s", in, got.Text(16), wantHex)
		}
	}

	invalid := []string{
		"01:6",
		"01:02:6",
		"01:",
		":01",
		"01::02",
		"01:a",
		"0x01:ab",
		"0X01:ab",
		"0x0X1",
		"+1",
		"0x+1",
		"00:00",
		"0",
		"-1",
		"",
	}
	for _, in := range invalid {
		if got, err := ParseSerial(in); err == nil {
			t.Errorf("ParseSerial(%q) = %s, want error", in, got.Text(16))
		}
	}
}
