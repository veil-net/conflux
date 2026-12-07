package pki

import "crypto/x509"

// The vocabulary for what resists a quantum computer, as anchor's observer names it: pqc
// for a post-quantum algorithm alone, hybrid for one beside a classical one, classical for
// neither.
const (
	ClassPQC       = "pqc"
	ClassHybrid    = "hybrid"
	ClassClassical = "classical"
)

// SignatureClass is the class of a certificate, request or list's signature.
func SignatureClass(a x509.SignatureAlgorithm) string {
	switch a {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return ClassPQC
	default:
		return ClassClassical
	}
}
