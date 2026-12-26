// Package cli is conflux's command surface.
//
// Two surfaces in one binary. Conflux owns a short list of verbs, and every other
// argument vector is handed to the embedded anchorctl untouched -- not parsed, not
// rewritten, not validated. That is the whole design, and it is why there is no CLI
// framework here: a framework owns the entire argv and errors on flags it does not
// know, which is precisely what makes pass-through impossible.
package cli

import (
	"context"
	"crypto/fips140"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/veil-net/conflux/internal/privcheck"
	"github.com/veil-net/conflux/internal/ui"
)

// verb is one conflux command.
type verb struct {
	run     func(ctx context.Context, args []string) int
	summary string

	// hidden keeps a verb out of the help listing (`serve`, the service manager entry point,
	// and `anchorctl`, the internal pass-through escape hatch).
	hidden bool
}

// verbs is the closed set of names conflux keeps for itself. Everything else passes
// through transparently to the embedded control binary.
//
// Five of them shadow an anchorctl command -- start, proxy, renew, status and observe --
// and each resolves its own collision rather than guessing. See the comment on
// each, and TestTheCollisionsAreTheDocumentedOnes, which reads the set off the
// embedded binary rather than leaving it to be counted by hand. help is anchorctl's
// too, and is not counted: conflux help prints conflux's commands and the curated
// node/realm pass-through commands.
var verbTable map[string]verb

func init() {
	verbTable = map[string]verb{
		"up":        {run: runUp, summary: "Join the overlay with a TUN network interface"},
		"enrol":     {run: runEnrol, summary: "Install a pre-issued credential manifest"},
		"pair":      {run: runPair, summary: "Display a QR code to pair a mobile device with this machine's realm"},
		"proxy":     {run: runProxy, summary: "Publish local services in userspace without a TUN interface"},
		"seed":      {run: runSeed, summary: "Run a userspace bootstrap and relay node"},
		"datanode":  {run: runDataNode, summary: "Run a dedicated PQC RAID data node"},
		"observe":   {run: runObserve, summary: "Monitor host traffic cryptography without joining the overlay"},
		"start":     {run: runStart, summary: "Start the overlay node from the saved configuration"},
		"down":      {run: runDown, summary: "Stop the overlay node (keep configuration and service)"},
		"renew":     {run: runRenew, summary: "Renew the credential on the running node"},
		"install":   {run: runInstall, summary: "Register the system boot service"},
		"reset":     {run: runReset, summary: "Remove service, configuration, and identity (keep conflux)"},
		"uninstall": {run: runUninstall, summary: "Remove service, configuration, identity, and conflux"},
		"status":    {run: runStatus, summary: "Show service, configuration, and node status"},
		"version":   {run: runVersion, summary: "Show conflux and embedded component versions"},
		"update":    {run: runUpdate, summary: "Update conflux to the latest release (or --dev build)"},
		"cert":      {run: runCert, summary: "Manage FIPS 140-3 post-quantum keys, certificates, and CAs"},
		"help":      {run: runHelp, summary: "Show help for conflux or a specific command"},
		"anchorctl": {run: runEscapeHatch, summary: "Run the embedded control binary directly", hidden: true},
		"serve":     {run: runServe, summary: "Run the service supervisor in the foreground", hidden: true},
	}
}

func verbs() map[string]verb { return verbTable }

// configureHint is how a machine is given a configuration, for every message that finds it
// has none: the commands that decide what it runs.
const configureHint = "  conflux up                          Join with a TUN network interface\n" +
	"  conflux proxy 8080=127.0.0.1:3000   Publish a local port in userspace\n" +
	"  conflux seed --port 4700            Run a bootstrap and relay node\n" +
	"  conflux datanode                    Run a dedicated PQC RAID data node\n" +
	"  conflux observe                     Monitor host traffic cryptography"

// anchorLifecycleVerbs are anchorctl commands conflux refuses to pass through
// while it owns the configuration, each mapped to the conflux verb that does it.
//
// Passing `stop` through would stop an anchor conflux believes is running, and
// `restart` would rebuild one from arguments its config file does not describe, which
// the next reboot would silently replace. `restart` names `start` rather than `up`,
// which re-decides the configuration and on a userspace machine drops the proxies.
// Both are reachable through the escape hatch by anyone who means it.
var anchorLifecycleVerbs = map[string]string{
	"stop":    "down",
	"restart": "start",
}

// Main dispatches. It returns an exit code rather than calling os.Exit so that the
// tests can drive it.
func Main(argv []string) int {
	if err := fipsRefusal(fips140.Version(), fips140.Enabled()); err != nil {
		ui.Errf("%v", err)

		return ExitChildFailed
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(argv) < 2 {
		return runHelp(ctx, nil)
	}

	name, rest := argv[1], argv[2:]

	// Nothing is forwarded from the first position. "conflux -socket X status"
	// would otherwise be ambiguous with conflux's own status, and a rule that is
	// sometimes right is worse here than one that always explains itself.
	if strings.HasPrefix(name, "-") {
		switch {
		case helpFlag(name):
			return runHelp(ctx, rest)
		case name == "-v", name == "--version", name == "-version":
			return runVersion(ctx, rest)
		default:
			ui.Errf("unknown option %q. Run 'conflux help' for available commands.", name)

			return ExitUsage
		}
	}

	if v, ok := verbs()[name]; ok {
		return v.run(ctx, rest)
	}

	if replacement, refused := anchorLifecycleVerbs[name]; refused {
		return refuseLifecycle(name, replacement)
	}

	return passthrough(argv[1:])
}

// fipsRefusal refuses a conflux built to run in FIPS 140-3 mode whose mode has been switched
// off, as anchord refuses one.
//
// A build against a frozen Go Cryptographic Module runs in the mode by default, and only a
// GODEBUG fips140=off turns it off. Running anyway would make every claim docs/security.md
// makes about this binary untrue while nothing on the machine said so, so every verb refuses,
// exiting 70: a service manager restarting into the same environment meets the same answer.
// A build against the toolchain's own tree ("latest") has nothing to refuse: OpenBSD's, which
// the module will not run on, and a plain `go build`.
func fipsRefusal(module string, enabled bool) error {
	if module == "latest" || enabled {
		return nil
	}

	return fmt.Errorf("this conflux is built against the Go Cryptographic Module %s to run in FIPS 140-3 mode,\n"+
		"  and GODEBUG has switched that mode off. Unset GODEBUG's fips140", module)
}

// refuseLifecycle directs lifecycle commands to conflux's managed equivalents.
func refuseLifecycle(name, replacement string) int {
	ui.Errf("%q is managed by conflux; use 'conflux %s' instead so the saved configuration stays in sync.",
		name, replacement)

	return ExitUsage
}

// verbFlags is the flag set of conflux NAME. Its usage, head and then the flags, goes whole to
// stdout where -h asked for it, and to stderr beneath a mistake: the flag package says what the
// mistake was, on the set's output, before it prints the usage, and -h it answers with the
// usage alone.
func verbFlags(name, head string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	out := new(flagOutput)
	fs.SetOutput(out)

	fs.Usage = func() {
		w := usageOut(out.mistake)

		fmt.Fprint(w, head)
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(out)
	}

	return fs
}

// usageOut is where a usage goes, a verb's or a list of commands: stdout where it was asked
// for, and stderr beneath a mistake, which leaves stdout to what the command was asked for.
func usageOut(mistake bool) io.Writer {
	if mistake {
		return ui.Errw
	}

	return ui.Out
}

// flagOutput is a verb's flag set's output: what the flag package says of a mistake, on stderr,
// and whether it has said one, which sends the usage after it there too.
type flagOutput struct{ mistake bool }

func (o *flagOutput) Write(p []byte) (int, error) {
	o.mistake = true

	return ui.Errw.Write(p)
}

// usageMistake prints fs's usage on stderr, for a mistake the flag package did not see: an
// argument too many or too few, or a flag the command cannot do without.
func usageMistake(fs *flag.FlagSet) {
	if out, ok := fs.Output().(*flagOutput); ok {
		out.mistake = true
	}

	fs.Usage()
}

// flagsAlone parses the arguments of a command that takes flags and nothing else, and says
// whether it may go on. An argument left over is a mistake, named on a line of its own with the
// usage beneath it, before anything is asked for or done: `sudo conflux up mynet`, its --taint forgotten, would
// otherwise join a network minted for it. Where it may not go on, exit is the command's status.
func flagsAlone(fs *flag.FlagSet, args []string) (exit int, ok bool) {
	if err := fs.Parse(args); err != nil {
		return usageExit(err), false
	}

	if fs.NArg() > 0 {
		ui.Errf("conflux %s takes no arguments, and got %q.\n", fs.Name(), fs.Arg(0))
		usageMistake(fs)

		return ExitUsage, false
	}

	return ExitOK, true
}

// flagName is the flag arg names, as a flag set reads it: the name after one dash or two, up to
// an "=" and its value. ok is false where arg is no flag's spelling, which a flag set never takes
// for a flag: a word with no dash, or a dash alone, is an argument; two dashes alone end its
// flags, and every word after them is an argument, whatever it looks like; three dashes, or an
// empty name, are bad syntax. splitFlags, helpFlag, observe's anchorctls and namesSocket read a
// flag through it.
func flagName(arg string) (name string, ok bool) {
	name, ok = strings.CutPrefix(arg, "-")
	if !ok {
		return "", false
	}

	name, _, _ = strings.Cut(strings.TrimPrefix(name, "-"), "=")

	return name, name != "" && name[0] != '-'
}

// splitFlags reads args as fs reads them, but with flags and arguments in any order, where the
// flag package alone ends the flags at the first argument. It is the one way a verb tells its
// flags from its arguments ahead of its flag set: proxy's, and cert's commands', which take both
// in any order, and the flag checks of start, renew and observe, which take flags alone.
//
// A word with a leading dash is a flag, but for a dash alone, which is an argument, and the "--"
// that ends the flags, after which every word is an argument, whatever it looks like. A flag fs
// defines that takes a value -- no boolean (isBoolFlag), and not written NAME=VALUE -- takes the
// next word for it, as fs.Parse does, whatever that word looks like: `--manifest -` names stdin,
// and `--taint --` is a taint, which ends no flags.
//
// flags is every flag, each with the value it takes after it, for fs.Parse, which refuses what is
// no flag's spelling (flagName) as bad syntax; positional the arguments, in the order given; and
// foreign the first flag fs does not define (when no earlier flag had bad syntax), but for a
// help flag (helpFlag), which fs answers without its being defined, or "".
func splitFlags(fs *flag.FlagSet, args []string) (flags, positional []string, foreign string) {
	expectValue := false
	badSyntax := false

	for i, a := range args {
		switch {
		case expectValue:
			flags = append(flags, a)
			expectValue = false
		case a == "--":
			return flags, append(positional, args[i+1:]...), foreign
		case a == "-" || !strings.HasPrefix(a, "-"):
			positional = append(positional, a)
		default:
			flags = append(flags, a)

			name, ok := flagName(a)
			if !ok {
				// Let fs.Parse report the bad flag syntax before blaming a later foreign flag.
				badSyntax = true
				continue
			}

			if fl := fs.Lookup(name); fl != nil {
				expectValue = !strings.Contains(a, "=") && !isBoolFlag(fl)
			} else if !badSyntax && foreign == "" && !helpFlag(a) {
				foreign = a
			}
		}
	}

	return flags, positional, foreign
}

// helpFirst reports whether fs, parsing args, reaches a help flag before anything it stops at:
// a flag it does not define, an argument, or the "--" that ends its flags. A flag's value is
// read as fs reads it, so a help flag given as one is no help flag.
func helpFirst(fs *flag.FlagSet, args []string) bool {
	value := false

	for _, a := range args {
		switch {
		case value:
			value = false
		case a == "--" || a == "-" || !strings.HasPrefix(a, "-"):
			return false
		case helpFlag(a):
			return true
		default:
			name, ok := flagName(a)
			if !ok {
				return false
			}

			fl := fs.Lookup(name)
			if fl == nil {
				return false
			}

			value = !strings.Contains(a, "=") && !isBoolFlag(fl)
		}
	}

	return false
}

// isBoolFlag is how the flag package itself tells a flag that takes no value.
func isBoolFlag(fl *flag.Flag) bool {
	b, ok := fl.Value.(interface{ IsBoolFlag() bool })

	return ok && b.IsBoolFlag()
}

// helpFlag reports whether arg asks for a usage, as a flag set takes it: -h or -help, after one
// dash or two, with a value or without (flagName). The one answer for conflux itself, every verb
// that looks at its flags before its flag set does, the cert command lists, and a pass-through,
// so none of them reads --h, which anchorctl's flag sets answer as -h, as anything else.
func helpFlag(arg string) bool {
	name, ok := flagName(arg)

	return ok && (name == "h" || name == "help")
}

// usageExit is the exit for flags that did not parse: 0 for -h, which asked for the usage it
// was given, and 2 for a mistake.
func usageExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}

	return ExitUsage
}

// fail prints an error and picks an exit code from its kind.
func fail(err error) int {
	if err == nil {
		return ExitOK
	}

	ui.Errf("%v", err)

	if errors.As(err, new(denied)) {
		return ExitDenied
	}

	return ExitError
}

// denied is a verb refused for want of root or Administrator, which exits 13.
type denied struct{ error }

// needsRoot refuses a verb that needs privilege, naming the command to run again: this
// invocation, flags and all. What somebody copies out of the refusal is then what they
// typed, and not `conflux up` without the --taint that decided which network it joins.
func needsRoot(what, verb string, args []string) error {
	if err := privcheck.Require(what, typed("conflux", append([]string{verb}, args...)...)); err != nil {
		return denied{err}
	}

	return nil
}

// typed is a command as it would be typed again, each word quoted where it has to be.
func typed(name string, args ...string) string {
	words := []string{shellWord(name)}
	for _, a := range args {
		words = append(words, shellWord(a))
	}

	return strings.Join(words, " ")
}

// shellWord quotes a word for the shell the refusal will be pasted into, when it holds
// anything but the characters every shell reads literally.
func shellWord(w string) string {
	if w != "" && strings.Trim(w, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_%+=:./-") == "" {
		return w
	}

	// PowerShell, where an Administrator retries, doubles a quote; a POSIX shell closes
	// the quoting around one.
	if runtime.GOOS == "windows" {
		return "'" + strings.ReplaceAll(w, "'", "''") + "'"
	}

	return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
}
