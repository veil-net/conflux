package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
)

// runEnrol installs a credential this machine was given rather than one it drew.
//
// **The only way a self-hosted node is provisioned**, because a guardian serves no
// enrolment endpoint: its operator commissions machines in advance and downloads a
// manifest per machine. That is the opposite of the alpha realm, where anyone may
// POST and get an identity nobody records, and the two are different products
// rather than different settings.
//
// It is not "enrol from a file", and the distinction runs through every refusal
// below. `up` enrols exactly once, when there is no manifest on disk, and never as
// a fallback for anything -- because a second enrolment is a second identity, a
// second AnchorID and a second overlay address, and every peer that knew the first
// is orphaned with nothing said. This verb has to obey the same rule or it becomes
// the way around it.
//
// Hence, in order and all before a byte is written:
//
//   - the document is decoded, so a realm manifest, a future format version or a
//     truncated download fails here rather than at the next boot;
//   - its renewalAuth is resolved, so a scheme this build does not implement is
//     read by the person holding the terminal rather than by a timer months later;
//   - its renewal URL is read, because that is where the API base comes from -- or,
//     for a document carrying no renewal fields at all, the credential is taken as
//     fixed-term and refused only if it has already expired, since nothing will
//     bring it back;
//   - an existing manifest is refused outright.
//
// **The manifest is the source, and the two flags are overrides.** A guardian
// document carries the renewal URL, the overlay address and the taints, because a
// guardian knows all three -- it allocated the address out of a range it keeps and
// it decided which compartment the machine belongs in. So the ordinary invocation is
// `conflux enrol --manifest FILE` and nothing more, and --api and --ipv4 exist for the
// case where a person at the terminal knows something the issuer did not. The taints
// have no flag: the credential commits to them, anchor starts the identity under no
// others, and a renewal restates them, so they are the issuer's and are taken as they
// are -- none included, which is the issuer's own realm's default compartment.
func runEnrol(_ context.Context, args []string) int {
	fs := verbFlags("enrol", "Usage: conflux enrol --manifest FILE [flags]\n\n"+
		"Install a pre-issued credential manifest (e.g. from a self-hosted guardian) instead of\n"+
		"enrolling automatically. Refuses to overwrite an existing credential.\n\n")

	manifest := fs.String("manifest", "", "path to the manifest file, or '-' for stdin")
	apiBase := fs.String("api", "", "override the API base URL (must match the manifest's renewal host)")
	ipv4 := fs.String("ipv4", "", "override the overlay IPv4 address allocated in the manifest")

	// The document is --manifest's, and the verb takes no argument: one given is a mistake,
	// named above the usage as every verb that takes none names it, rather than ignored.
	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if *manifest == "" {
		usageMistake(fs)

		return ExitUsage
	}

	if err := needsRoot("installing a credential", "enrol", args); err != nil {
		return fail(err)
	}

	d := paths.Default()
	if err := d.EnsureAll(); err != nil {
		return fail(err)
	}

	if err := importCredential(d, *manifest, *apiBase, *ipv4); err != nil {
		return fail(err)
	}

	return ExitOK
}

// importCredential is everything runEnrol does once the flags are parsed.
//
// Split out for the same reason `install` is split out of `runInstall`: the verb
// owns the terminal -- flags, privilege, exit codes -- and this owns the decision,
// so the refusals below are reachable from a test rather than only from a root
// shell. Every one of them is a refusal somebody will eventually hit.
func importCredential(d paths.Dirs, manifestPath, apiBase, ipv4Flag string) error {
	// Read before the lock is taken, not under it: stdin may be a person, or a pipe from a
	// slow fetch, and the supervisor's bring-up, renewals and shutdown all wait on this
	// lock. Its verdict waits for the check below.
	env, readErr := readEnvelope(manifestPath)

	// Held from the check that no manifest exists to the write of this one, like every
	// other writer of it: a supervisor enrolling under the lock at the same moment would
	// otherwise leave one identity running and another on disk.
	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		return err
	}
	defer unlock()

	// First, whatever the new document turned out to be. The check is about an identity
	// that already exists, so it must not depend on the new document being any good --
	// otherwise a malformed file reports its own problem and hides this one.
	if config.HasManifest(d) {
		return fmt.Errorf(
			"this machine already has a credential at %s.\n"+
				"  Installing another replaces its identity: a different AnchorID, a different\n"+
				"  overlay address, and every peer that knew the old one left with no way to\n"+
				"  learn the new one. If that is genuinely what you want, say so deliberately:\n"+
				"  `conflux reset`, which deletes the credential and keeps conflux, then enrol",
			d.ManifestFile())
	}

	if readErr != nil {
		return readErr
	}

	m, err := enrol.Decode(env)
	if err != nil {
		return err
	}

	// Resolved rather than merely present. This is the one moment a person is here
	// to read "upgrade conflux", so the refusal that the renewal path defers lands
	// here instead -- before the machine is configured to depend on it.
	if _, err := m.Auth(); err != nil {
		return err
	}

	base, err := chooseAPIBase(m, apiBase)
	if err != nil {
		return err
	}

	// An expired credential never comes back here. One that does not renew never does
	// anywhere; one that does renews by the AnchorID a started anchor reports, and anchor
	// will not start one on an expired chain. Installing it would also make it the identity
	// this verb refuses to replace -- so it is refused here, while a person is present.
	if !m.NotAfter().After(time.Now()) {
		return fmt.Errorf(
			"the credential expired %s, and anchor will not start on an expired one.\n"+
				"  Get a fresh one from its issuer", describeExpiry(m.NotAfter()))
	}

	address, err := chooseImportedIPv4(m, ipv4Flag)
	if err != nil {
		return err
	}

	compartments, err := importedTaints(m)
	if err != nil {
		return err
	}

	cfg, err := loadOrNew(d)
	if err != nil {
		return err
	}

	// Empty only for a fixed-term credential with no --api, which renews against
	// nothing, so whatever the configuration already says is left to say it.
	if base != "" {
		cfg.APIBaseURL = base
	}

	// Only when there is one. With none, the machine has not been asked, and the
	// `up` or `proxy` that follows asks. Gateway mode carries no overlay IPv4 of its own.
	if address != "" {
		if cfg.Anchor() && cfg.Served().Gateway {
			if ipv4Flag != "" {
				return errors.New("this machine is configured for --gateway, which cannot be used with --ipv4")
			}

			address = ""
		} else {
			cfg.IPv4 = &address
		}
	}

	// Always, none included: conflux.json mirrors what the credential grants, which every
	// start checks it against.
	cfg.Taints = compartments

	if err := seedExport(cfg, m); err != nil {
		return err
	}

	if err := seedFallback(cfg, m); err != nil {
		return err
	}

	// **The configuration first, then the manifest, and the order is the recovery
	// story rather than a preference.**
	//
	// Crash between the two this way round and the machine has a config naming a
	// guardian and no identity: `up` finds no manifest, tries to enrol, is refused
	// by an API that serves no such route, and re-running this verb works because
	// HasManifest is still false. Nothing is lost.
	//
	// The other way round is not recoverable. A manifest lands, the config write
	// fails, and the machine now holds an identity it refuses to replace alongside
	// an apiBaseUrl pointing at the public API -- so the first renewal is refused
	// by SameHost, months later, naming two hosts the operator never chose between.
	if err := saveImported(d, cfg, env); err != nil {
		return err
	}

	ui.Printf("credential installed\n")
	ui.Field("from", manifestPath)

	if base != "" {
		ui.Field("api", base)
	}

	if m.Renews() {
		ui.Field("renewal", m.RenewalURL())
	} else {
		ui.Field("renewal", "none: it runs to its expiry and is then replaced")
	}

	ui.Field("expires", m.NotAfter().Format("2006-01-02 15:04 MST"))

	if address != "" {
		ui.Field("ipv4", address)
	}

	ui.Field("taint", joinTaints(compartments))

	if len(m.Bootstrap()) > 0 {
		ui.Field("bootstrap", strings.Join(m.Bootstrap(), ", "))
	}

	if len(m.FallbackPeers()) > 0 {
		ui.Field("fallback peers", strings.Join(m.FallbackPeers(), ", "))
	}

	if note := fallbackListenNote(cfg, ""); note != "" {
		ui.Field("fallback", note)
	}

	// Said rather than obeyed: conflux passes -serve-exit and -gateway itself on every
	// start, so the issuer's word is only worth repeating to the person who decides.
	noIPv4Hint := ""
	if cfg.OverlayIPv4() != "" {
		noIPv4Hint = " --no-ipv4"
	}

	outboundHint := ""
	if m.OutboundOnly() && !cfg.OutboundOnly {
		ui.Field("outboundOnly", "commissioned as outbound-only; conflux runs outbound-only only when told to")
		outboundHint = " --outbound-only"
	}

	dataHint := ""
	if m.DataNode() && !cfg.DataEnabled() {
		ui.Field("dataNode", "commissioned as a PQC RAID data node; conflux runs one only when told to")
		dataHint = " --data"
		if outboundHint == "" && !cfg.OutboundOnly && !m.Gateway() && !cfg.Gateway {
			dataHint = " --data --s3-listen overlay:9000"
		}
	}

	switch {
	case m.Exit() && m.Gateway() && (!cfg.ServeExit || !cfg.Gateway):
		ui.Field("exit", "commissioned as a gateway exit; conflux serves an exit and gateway mode only when told to")
		ui.Printf("\nNext: sudo conflux up --serve-exit --gateway%s%s%s\n", noIPv4Hint, outboundHint, dataHint)

		return nil
	case m.Exit() && !cfg.ServeExit:
		ui.Field("exit", "commissioned as one; conflux serves an exit only when told to")
		ui.Printf("\nNext: sudo conflux up --serve-exit%s%s\n", outboundHint, dataHint)

		return nil
	case m.Gateway() && !cfg.Gateway:
		ui.Field("gateway", "commissioned as a gateway; conflux runs gateway mode only when told to")
		ui.Printf("\nNext: sudo conflux up --gateway --subnet SUBNET%s%s%s\n", noIPv4Hint, outboundHint, dataHint)

		return nil
	case m.DataNode() && !cfg.DataEnabled() && outboundHint == "" && !cfg.OutboundOnly && !cfg.Gateway:
		if m.FixedTerm() && m.ListenPort() > 0 {
			ui.Printf("\nNext: sudo conflux datanode --s3-listen overlay:9000  (or: sudo conflux seed --data --s3-listen overlay:9000)\n")
		} else {
			ui.Printf("\nNext: sudo conflux datanode --s3-listen overlay:9000\n")
		}

		return nil
	case m.FixedTerm() && !m.Exit() && !m.Gateway() && m.ListenPort() > 0 && outboundHint == "" && !cfg.OutboundOnly && !cfg.Gateway:
		ui.Printf("\nNext: sudo conflux seed\n")

		return nil
	}

	ui.Printf("\nNext: sudo conflux up%s%s\n", outboundHint, dataHint)

	return nil
}

// describeExpiry says when a credential lapsed, or that it never said.
func describeExpiry(notAfter time.Time) string {
	if notAfter.IsZero() {
		return "at a moment it does not state"
	}

	return notAfter.Format(time.RFC3339)
}

// readEnvelope reads the document, from a file or from stdin.
//
// Stdin is there so a manifest can be piped from wherever it was fetched without
// landing on disk at whatever mode the shell's umask chose. anchorctl spells the
// same thing the same way -- `-manifest -` -- so the two tools do not disagree
// about a convention an operator has already learned.
func readEnvelope(path string) (config.Envelope, error) {
	in := os.Stdin

	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("read the manifest: %w", err)
		}
		defer f.Close()

		in = f
	}

	// One bound for both, and refused rather than cut: a document cut short is a decode
	// error that names everything but the size.
	b, err := io.ReadAll(io.LimitReader(in, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("read the manifest: %w", err)
	}

	if len(b) > maxManifest {
		return nil, fmt.Errorf("the manifest is over %d KiB, and no manifest is that large", maxManifest>>10)
	}

	env := config.Envelope(strings.TrimSpace(string(b)))
	if len(env) == 0 {
		return nil, errors.New("the manifest is empty")
	}

	return env, nil
}

// maxManifest bounds what is read as a manifest. A real one is a few kilobytes.
const maxManifest = 1 << 20

// chooseAPIBase is the API this machine renews against: --api when it was given, and
// the origin of the document's renewalUrl otherwise.
//
// --api is an override rather than a requirement. A manifest carries an absolute
// renewalUrl -- a self-hosted API is wherever its operator put it -- so the base is
// already in the document. The document carries the identity seed and the renewal bearer
// too, so whoever could rewrite its renewalUrl already holds everything a redirect would
// steal, and retyping the host buys a typo rather than a check. Given, it is also an
// assertion: the document must renew against the same host, refused now naming both rather
// than at the first renewal months later.
//
// A fixed-term credential names no renewal URL, so there is nothing to read a base out
// of and no host to check --api against: the flag is held to config.CheckAPIURL alone, as
// below, and empty leaves the configuration's API as it was. Nothing asks it for this
// credential anyway.
//
// Either way the API installed, and the renewal URL, are held to config.CheckAPIURL, as
// every start and renewal holds them: one they refuse is refused here, while a person is
// present, rather than installed and then refused for good at the next start. The renewal
// URL is parsed once, by config.ParseAPIURL, which checks it as CheckAPIURL does, and the
// base or the host check is read off what it parsed.
func chooseAPIBase(m *enrol.Manifest, flagValue string) (string, error) {
	if flagValue != "" {
		if err := config.CheckAPIURL(flagValue); err != nil {
			return "", fmt.Errorf("--api: %w", err)
		}
	}

	raw := m.RenewalURL()

	switch {
	case raw == "" && m.FixedTerm():
		return flagValue, nil
	case raw == "" && m.RenewalAuth() == "" && m.RenewalSecret() != "":
		return "", errors.New(
			"the manifest carries renewalSecret with no renewalAuth or renewalUrl.\n" +
				"  It holds a renewal secret but says neither how to authenticate nor where to send one,\n" +
				"  so nothing would ever renew it. The issuer has to set them")
	case raw == "":
		return "", fmt.Errorf(
			"the manifest says renewalAuth %q and carries no renewalUrl.\n"+
				"  It says how to authenticate a renewal and not where to send one, so nothing\n"+
				"  would ever renew it. The issuer has to set it", m.RenewalAuth())
	}

	renewal, err := config.ParseAPIURL(raw)
	if err != nil {
		return "", fmt.Errorf("renewalUrl: %w", err)
	}

	// The origin alone -- scheme, host and port -- is the base: a renewal URL is a path on an
	// API, and taken whole as a base it would make every later request a child of one node's
	// credential route. It is read off what ParseAPIURL parsed, and so held to CheckAPIURL, as
	// every renewal sent to it is: a base no renewal could reach is never read.
	if flagValue == "" {
		return renewal.Scheme + "://" + renewal.Host, nil
	}

	if err := enrol.SameHost(renewal, flagValue); err != nil {
		return "", fmt.Errorf("%w.\n"+
			"  --api and the document disagree. Drop the flag to use the host the manifest\n"+
			"  names, or get a manifest issued for the API you meant", err)
	}

	return flagValue, nil
}

// importedTaints are the ones the credential grants, checked.
//
// Validated rather than copied through: a taint conflux cannot represent is a machine
// that installs cleanly and then fails to come up, with the reason arriving from anchor
// rather than from the document that caused it. An alpha credential granting none is
// the realm's shared compartment, which conflux never puts a machine in; an issued one
// granting none is its issuer's own realm's default compartment, and is taken.
func importedTaints(m *enrol.Manifest) ([]string, error) {
	values := unique(m.Taints())

	if len(values) == 0 && m.Alpha() {
		return nil, errors.New(
			"this is an alpha credential granting no taints, which is the realm's shared compartment:\n" +
				"  every untainted device in it can reach this machine. conflux never puts a machine there;\n" +
				"  draw one in a network of its own with  conflux up --taint T")
	}

	if err := config.ValidateTaints(values); err != nil {
		return nil, fmt.Errorf("the taints this credential grants: %w", err)
	}

	return values, nil
}

// chooseImportedIPv4 takes the flag if there is one, otherwise whatever the issuer
// allocated. The flag wins, because a person typing one now is a later decision
// than a document written earlier.
func chooseImportedIPv4(m *enrol.Manifest, flagValue string) (string, error) {
	value := flagValue
	if value == "" {
		value = m.IPv4()
	}

	if value == "" {
		return "", nil
	}

	if _, err := config.ParseOverlayIPv4(value); err != nil {
		return "", err
	}

	return value, nil
}

// seedExport copies the issuer's telemetry block into the configuration, once.
//
// Validated here rather than written and discovered later: a block naming no
// endpoint, or no signal, is a machine that starts cleanly and exports nothing, and
// the symptom of that arrives weeks afterwards as an absence on a dashboard.
//
// An existing block wins. Re-importing is refused anyway, so the only way to reach
// this with one already set is an operator who wrote it themselves -- and a
// document must not overwrite that.
func seedExport(cfg *config.Config, m *enrol.Manifest) error {
	raw := m.Export()
	if len(raw) == 0 || cfg.Export != nil {
		return nil
	}

	var export config.Export
	if err := json.Unmarshal(raw, &export); err != nil {
		return fmt.Errorf("the manifest's export block is not one conflux understands: %w", err)
	}

	if err := export.Validate(); err != nil {
		return fmt.Errorf("the manifest's export block: %w", err)
	}

	cfg.Export = &export

	return nil
}

// seedFallback validates the manifest's stream-fallback fields and copies its listener
// settings and fallbackAfter into cfg once, like seedExport. fallbackPeers stays in the
// manifest (like bootstrap) so renewals keep it current without rewriting conflux.json.
func seedFallback(cfg *config.Config, m *enrol.Manifest) error {
	if err := config.ValidateFallbackPeers(m.FallbackPeers()); err != nil {
		return fmt.Errorf("the manifest's fallbackPeers: %w", err)
	}

	listen, domain, path, after := m.FallbackListen(), m.FallbackDomain(), m.FallbackPath(), m.FallbackAfter()
	if listen == "" && (domain != "" || path != "") {
		return errors.New("the manifest sets fallbackDomain or fallbackPath without fallbackListen")
	}

	if listen != "" {
		if err := config.ValidateFallbackListen(listen); err != nil {
			return fmt.Errorf("the manifest's fallbackListen: %w", err)
		}

		if domain != "" {
			if err := config.ValidateFallbackDomain(domain); err != nil {
				return fmt.Errorf("the manifest's fallbackDomain: %w", err)
			}
		}

		if path != "" {
			if err := config.ValidateFallbackPath(path); err != nil {
				return fmt.Errorf("the manifest's fallbackPath: %w", err)
			}
		}

		if cfg.Uplink == "" && cfg.FallbackListen == "" {
			cfg.FallbackListen = listen
			if domain != "" && cfg.FallbackDomain == "" && cfg.FallbackCert == "" && cfg.FallbackKey == "" {
				cfg.FallbackDomain = domain
			}

			if path != "" && cfg.FallbackPath == "" {
				cfg.FallbackPath = path
			}
		}
	}

	if after != "" {
		if err := config.ValidateFallbackAfter(after); err != nil {
			return fmt.Errorf("the manifest's fallbackAfter: %w", err)
		}

		if cfg.Uplink == "" && cfg.FallbackAfter == "" {
			cfg.FallbackAfter = after
		}
	}

	return nil
}

func saveImported(d paths.Dirs, cfg *config.Config, env config.Envelope) error {
	// Mode is whatever it already was, or TUN for a machine with no configuration
	// yet: this verb installs a credential and does not decide what the machine
	// does with it. `up`, `proxy`, `seed`, `datanode` and `observe` still own that, and any of them
	// run after this reads the identity that is there rather than drawing one.
	if cfg.Mode == "" {
		cfg.Mode = config.ModeTUN
	}

	// config.Save and not Validate: what lands here is half a configuration on purpose.
	// `up`, `proxy`, `seed`, `datanode` and `observe` own the mode and everything else a machine does,
	// and the half that matters here is apiBaseUrl and the taints the credential grants.
	if err := config.Save(d, cfg); err != nil {
		return err
	}

	// A state.json left from an identity removed by hand would have the next start renew
	// this one under the old AnchorID. Before the manifest: with none on disk it describes
	// no identity there is, so clearing it first loses nothing whichever write fails. One
	// this build cannot read, which a start refuses, is replaced: nothing it said about the
	// identity before would outlast NewIdentity anyway.
	st, err := config.LoadState(d)
	if read := (*fs.PathError)(nil); errors.As(err, &read) {
		return err
	} else if err != nil {
		st = &config.State{}
	}

	st.NewIdentity()

	if err := config.SaveState(d, st); err != nil {
		return err
	}

	return config.SaveManifest(d, env)
}
