package cli

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/veil-net/conflux/internal/pki"
	"github.com/veil-net/conflux/internal/ui"
)

// cert p12: PKCS#12 bundles, in the one profile FIPS 140-3 approves throughout. See
// internal/pki/pkcs12.go.

var p12Cmds map[string]certCommand

func init() {
	p12Cmds = map[string]certCommand{
		"export": {
			runP12Export,
			"export (--key KEY --cert CERT [--chain CHAIN] | --in PEM) --out FILE [--name NAME]",
			"Bundle a private key, certificate, and chain into PKCS#12",
		},
		"import": {
			runP12Import,
			"import BUNDLE --key-out KEY --cert-out CERT [--chain-out CHAIN] [--encrypt]",
			"Extract key, certificate, and chain from a PKCS#12 bundle",
		},
	}
}

func runCertP12(ctx context.Context, args []string) int {
	if code, listed := commandList(args, p12Usage); listed {
		return code
	}

	c, ok := p12Cmds[args[0]]
	if !ok {
		ui.Errf("%q is not a cert p12 command: export or import", args[0])

		return ExitUsage
	}

	return c.run(ctx, args[1:])
}

// p12Usage writes cert p12's commands.
func p12Usage(w io.Writer) {
	printCertCommands(w,
		"Usage: conflux cert p12 <export|import> [flags]\n\n"+
			"Export or import FIPS 140-3 PKCS#12 bundles (PBES2 + PBMAC1).\n\n"+
			"Commands:\n",
		8, p12Cmds,
		"\nRun 'conflux cert p12 <command> -h' for command flags.\n",
	)
}

func p12Flags(name string) *flag.FlagSet {
	c := p12Cmds[name]

	return certFlagsNamed("p12 "+name, c.summary, "p12 "+c.usage)
}

func runP12Export(ctx context.Context, args []string) int {
	fs := p12Flags("export")
	keyPath := fs.String("key", "", "the private key")
	certPath := fs.String("cert", "", "its certificate, and after it in the file, its chain")
	chainPath := fs.String("chain", "", "more of the chain, the issuer first")
	in := fs.String("in", "", "a PEM file holding the key and the certificates together, such as `openssl pkcs12 -nodes` writes; - is stdin")
	name := fs.String("name", "", "the friendly name an importer shows; the certificate's CN when empty")
	out := fs.String("out", "", "where to write the bundle; - is stdout")
	force := fs.Bool("force", false, "replace a bundle already at --out")
	pass := registerPass(fs, "", "to open --key")
	p12 := registerPass(fs, "p12-", "to protect the bundle with")

	if _, code, ok := certParse(fs, args, none); !ok {
		return code
	}

	if err := required(fs, "out"); err != nil {
		return fail(err)
	}

	key, certs, err := exportInputs(ctx, *in, *keyPath, *certPath, *chainPath, pass)
	if err != nil {
		return fail(err)
	}

	// The key's certificate first, the rest in the order given; check before prompting for a passphrase.
	matched := false
	for i, c := range certs {
		if pki.SamePublicKey(c.PublicKey, key.Public()) {
			copy(certs[1:i+1], certs[:i])
			certs[0] = c
			matched = true

			break
		}
	}

	if !matched {
		return fail(errors.New("none of the certificates matches the private key"))
	}

	if *name == "" {
		*name = certs[0].Subject.CommonName
	}

	pw, err := p12.get(ctx, "Passphrase for the bundle: ", true)
	if err != nil {
		return fail(err)
	}
	defer clear(pw)

	der, err := pki.EncodePKCS12(key, certs, pw, *name)
	if err != nil {
		return fail(err)
	}

	if *out == "-" {
		if pki.StdoutIsTerminal() {
			return fail(errors.New("refusing to write a binary PKCS#12 bundle to a terminal: name a file with --out, or redirect stdout"))
		}

		if _, err := pki.Stdout.Write(der); err != nil {
			return fail(err)
		}

		return ExitOK
	}

	if err := pki.WriteFile(*out, der, 0o600, !*force); err != nil {
		if errors.Is(err, pki.ErrExists) {
			return fail(fmt.Errorf("%s is already there; --force replaces it", *out))
		}

		return fail(err)
	}

	note("Wrote %s's key (%s) and %d certificate(s) to %s: PBES2 and PBMAC1, AES-256-CBC and HMAC-SHA-256.",
		certs[0].Subject, pki.Describe(key.Public()).Name, len(certs), *out)

	return ExitOK
}

// exportInputs is what export bundles: from --in, or from --key, --cert and --chain.
func exportInputs(ctx context.Context, in, keyPath, certPath, chainPath string, pass passFlags) (crypto.Signer, []*x509.Certificate, error) {
	switch {
	case in != "" && (keyPath != "" || certPath != "" || chainPath != ""):
		return nil, nil, errors.New("--in holds the key and certificates together; it takes no --key, --cert or --chain")
	case in == "" && (keyPath == "" || certPath == ""):
		return nil, nil, errors.New("conflux cert p12 export needs --key and --cert, or --in")
	}

	if in == "" {
		key, err := loadKey(ctx, keyPath, pass)
		if err != nil {
			return nil, nil, err
		}

		certs, err := loadCerts(certPath)
		if err != nil {
			return nil, nil, err
		}

		if chainPath != "" {
			more, err := loadCerts(chainPath)
			if err != nil {
				return nil, nil, err
			}

			certs = append(certs, more...)
		}

		return key, certs, nil
	}

	objs, err := pki.ReadFile(in)
	if err != nil {
		return nil, nil, err
	}
	defer clearSecrets(objs)

	var (
		key   crypto.Signer
		certs []*x509.Certificate
	)

	for _, o := range objs {
		switch o.Kind {
		case pki.KindPrivateKey, pki.KindEncryptedKey:
			if key != nil {
				return nil, nil, fmt.Errorf("%s holds more than one key, and a bundle holds one", in)
			}

			p8 := o.DER
			if o.Kind == pki.KindEncryptedKey {
				if p8, err = decryptKey(ctx, o.DER, "Passphrase for the key in "+in+": ", pass); err != nil {
					return nil, nil, err
				}
				defer clear(p8)
			}

			if key, err = pki.ParsePrivateKey(p8); err != nil {
				return nil, nil, err
			}
		case pki.KindCertificate:
			c, err := x509.ParseCertificate(o.DER)
			if err != nil {
				return nil, nil, err
			}

			certs = append(certs, c)
		}
	}

	if key == nil || len(certs) == 0 {
		return nil, nil, fmt.Errorf("%s needs a private key and its certificate", in)
	}

	return key, certs, nil
}

func runP12Import(ctx context.Context, args []string) int {
	fs := p12Flags("import")
	keyOut := fs.String("key-out", "", "where to write the private key")
	certOut := fs.String("cert-out", "", "where to write the key's certificate")
	chainOut := fs.String("chain-out", "", "where to write the rest of the chain; with none, it follows the certificate in --cert-out")
	encrypt := fs.Bool("encrypt", false, "write the key encrypted under the bundle's passphrase, rather than in the clear")
	force := fs.Bool("force", false, "replace a key already at --key-out")
	p12 := registerPass(fs, "p12-", "to open the bundle")

	pos, code, ok := certParse(fs, args, exactly(1))
	if !ok {
		return code
	}

	if err := required(fs, "key-out", "cert-out"); err != nil {
		return fail(err)
	}

	der, err := pki.ReadRaw(pos[0], "bundle")
	if err != nil {
		return fail(err)
	}

	if err := pki.CheckPKCS12(der); err != nil {
		return fail(fmt.Errorf("%s: %w", pos[0], err))
	}

	pw, err := p12.get(ctx, "Passphrase for "+pos[0]+": ", false)
	if err != nil {
		return fail(err)
	}
	defer clear(pw)

	key, certs, err := pki.DecodePKCS12(der, pw)
	if err != nil {
		return fail(fmt.Errorf("%s: %w", pos[0], err))
	}

	var keyPass []byte
	if *encrypt {
		keyPass = pw
	}

	keyObj, err := pki.KeyObject(key, keyPass)
	if err != nil {
		return fail(err)
	}
	if keyObj.Secret() {
		defer clear(keyObj.DER)
	}

	if err := pki.Write(*keyOut, []pki.Object{keyObj}, false, *force); err != nil {
		return fail(err)
	}

	certObjs := []pki.Object{{Kind: pki.KindCertificate, DER: certs[0].Raw}}

	var chainObjs []pki.Object
	for _, c := range certs[1:] {
		chainObjs = append(chainObjs, pki.Object{Kind: pki.KindCertificate, DER: c.Raw})
	}

	if *chainOut == "" {
		certObjs = append(certObjs, chainObjs...)
	} else if len(chainObjs) > 0 {
		if err := pki.Write(*chainOut, chainObjs, false, false); err != nil {
			return fail(err)
		}
	}

	if err := pki.Write(*certOut, certObjs, false, false); err != nil {
		return fail(err)
	}

	how := "in the clear, readable by its owner alone"
	if *encrypt {
		how = "encrypted under the bundle's passphrase"
	}

	note("Wrote %s's %s key to %s, %s, and %d certificate(s).", certs[0].Subject, pki.Describe(key.Public()).Name,
		*keyOut, how, len(certs))

	return ExitOK
}
