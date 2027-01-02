package cli

import (
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/veil-net/conflux/anchor"
	"github.com/veil-net/conflux/internal/anchortest"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
	"github.com/veil-net/conflux/internal/privcheck"
	"github.com/veil-net/conflux/internal/ui"
)

func capture(t *testing.T, argv ...string) (stdout, stderr string, code int) {
	t.Helper()

	out, errBuf := captureUI(t)

	code = Main(append([]string{"conflux"}, argv...))

	return out.String(), errBuf.String(), code
}

var usageCommand = regexp.MustCompile(`(?m)^\s{4}([a-z][a-z-]+)\s`)

func anchorctlCommands(t *testing.T, bin string) map[string]bool {
	t.Helper()

	out, _ := exec.Command(bin, "help").CombinedOutput()

	found := map[string]bool{}
	for _, m := range usageCommand.FindAllStringSubmatch(string(out), -1) {
		found[m[1]] = true
	}

	if len(found) < 10 {
		t.Fatalf("scraped only %d commands from anchorctl help; the format changed:\n%s", len(found), out)
	}

	return found
}

func TestLifecycleVerbsAreRefusedWithTheAlternative(t *testing.T) {
	for name, want := range map[string]string{
		"stop": "conflux down", "restart": "conflux start",
	} {
		_, errOut, code := capture(t, name)

		if code != ExitUsage {
			t.Errorf("conflux %s exited %d, want %d", name, code, ExitUsage)
		}

		if !strings.Contains(errOut, want) {
			t.Errorf("conflux %s should name %q; it said:\n%s", name, want, errOut)
		}

		if strings.Contains(errOut, "anchorctl") {
			t.Errorf("conflux %s must not mention anchorctl; it said:\n%s", name, errOut)
		}
	}
}

// TestStartRefusesAnchorctlFlags: conflux's start takes no flags.
func TestStartRefusesAnchorctlFlags(t *testing.T) {
	for _, args := range [][]string{
		{"start", "-cred", "x.cred"},
		{"start", "-identity=k.key"},
		{"start", "--root", "genesis.pub"},
	} {
		_, errOut, code := capture(t, args...)

		if code != ExitUsage {
			t.Errorf("conflux %v exited %d, want %d", args, code, ExitUsage)
		}

		if !strings.Contains(errOut, "unknown flag") || strings.Contains(errOut, "anchorctl") {
			t.Errorf("conflux %v should refuse unknown flag without naming anchorctl; it said:\n%s", args, errOut)
		}
	}
}

// TestProxyRefusesAnchorctlFlags: unknown flags on proxy are refused clearly.
func TestProxyRefusesAnchorctlFlags(t *testing.T) {
	for _, args := range [][]string{
		{"proxy", "-add", "8080=127.0.0.1:3000"},
		{"proxy", "-rm", "8080"},
		{"proxy", "-add=8080=127.0.0.1:3000"},
	} {
		_, errOut, code := capture(t, args...)

		if code != ExitUsage {
			t.Errorf("%v exited %d, want %d", args, code, ExitUsage)
		}

		if !strings.Contains(errOut, "unknown flag") || strings.Contains(errOut, "anchorctl") {
			t.Errorf("%v should refuse unknown flag without naming anchorctl; it said:\n%s", args, errOut)
		}
	}
}

// TestHelpBeforeForeignFlagPrintsUsage: a help flag reached before any foreign flag prints
// the verb's usage and exits 0, even when a foreign flag appears later (and for proxy, even
// after positional port specs).
func TestHelpBeforeForeignFlagPrintsUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"proxy", "-h", "-add"}, "Usage: conflux proxy"},
		{[]string{"proxy", "8080=127.0.0.1:3000", "-h", "-add"}, "Usage: conflux proxy"},
		{[]string{"observe", "-h", "-start"}, "Usage: conflux observe"},
		{[]string{"renew", "-h", "-cred", "x"}, "Usage: conflux renew"},
		{[]string{"start", "-h", "-manifest", "x"}, "Usage: conflux start"},
	} {
		out, errOut, code := capture(t, tc.args...)
		if code != ExitOK || !strings.Contains(out, tc.want) || errOut != "" {
			t.Errorf("%v exited %d (want %d)\nstdout:\n%s\nstderr:\n%s", tc.args, code, ExitOK, out, errOut)
		}
	}
}

func TestBadFlagSyntaxBeforeForeignFlag(t *testing.T) {
	_, errOut, code := capture(t, "observe", "---x", "-start")
	if code != ExitUsage || !strings.Contains(errOut, "bad flag syntax") {
		t.Errorf("observe ---x -start exited %d (want %d)\nstderr:\n%s", code, ExitUsage, errOut)
	}
}

func TestBareProxyExplainsUsage(t *testing.T) {
	_, errOut, code := capture(t, "proxy")

	if code != ExitUsage {
		t.Errorf("bare proxy exited %d, want %d", code, ExitUsage)
	}

	if !strings.Contains(errOut, "8080=127.0.0.1:3000") || strings.Contains(errOut, "anchorctl") {
		t.Errorf("bare proxy should show example without mentioning anchorctl; it said:\n%s", errOut)
	}
}

// TestTopLevelFlagIsNotForwarded: "conflux -socket X status" would be ambiguous
// with conflux's own status, so nothing is forwarded from the first position.
func TestTopLevelFlagIsNotForwarded(t *testing.T) {
	_, errOut, code := capture(t, "-socket", "/tmp/x", "status")

	if code != ExitUsage {
		t.Errorf("exited %d, want %d", code, ExitUsage)
	}

	if !strings.Contains(errOut, "conflux help") || strings.Contains(errOut, "anchorctl") {
		t.Errorf("should direct to conflux help without naming anchorctl; it said:\n%s", errOut)
	}
}

func TestHelpListsEveryVisibleVerb(t *testing.T) {
	t.Cleanup(paths.UseRoot(t.TempDir()))

	out, _, code := capture(t, "help")
	if code != ExitOK {
		t.Fatalf("help exited %d", code)
	}

	// Whole rows of the listing, "  up         Join...": "up" is in "update" too.
	for name, v := range verbs() {
		if listed := strings.Contains(out, "\n  "+name+" "); listed == v.hidden {
			t.Errorf("help lists %q: %v; it is hidden: %v", name, listed, v.hidden)
		}
	}

	if strings.Contains(out, "anchorctl") {
		t.Errorf("help must not mention anchorctl:\n%s", out)
	}
}

// TestHelpForACommandIsThatCommands: `conflux help X` is X's own usage, whichever
// binary X belongs to, except for the two of conflux's with no usage of their own to
// print, help and status, which get the whole page, as `conflux help` does. A leading -- is
// no command, and is passed to no anchorctl: help -- is the whole page, and help -- up up's
// usage. The pass-through is stubbed, since on Unix it would replace the test binary.
func TestHelpForACommandIsThatCommands(t *testing.T) {
	ran := stubAnchorctl(t)

	for _, args := range [][]string{{"up"}, {"version"}, {"--", "up"}} {
		name := args[len(args)-1]
		*ran = ranAnchorctl{}

		out, _, code := capture(t, append([]string{"help"}, args...)...)
		if code != ExitOK || !strings.Contains(out, "Usage: conflux "+name) || strings.Contains(out, "Commands:") || ran.bin != "" {
			t.Errorf("help %s exited %d, passing %q through, and printed:\n%s", strings.Join(args, " "), code, ran.bin, out)
		}
	}

	for _, name := range []string{"help", "status", "--"} {
		*ran = ranAnchorctl{}

		if out, _, code := capture(t, "help", name); code != ExitOK || !strings.Contains(out, "Commands") || ran.bin != "" {
			t.Errorf("help %s exited %d, passing %q through, printing no Commands:\n%s", name, code, ran.bin, out)
		}
	}
}

// TestUsageIsOneStream: -h asks for a command's usage, so it is answered -- exit 0 -- and whole
// on stdout, the flags with the synopsis, where a pager or grep reads it, and passed to no
// anchorctl. Every word a flag set takes for help asks it, --h among them, of conflux itself and
// of every verb: start and renew, which read any other flag as anchorctl's, included, and help,
// whose own usage is the whole page, since a help flag names no command. The pass-through is
// stubbed, since on Unix it would replace the test binary with anchorctl.
func TestUsageIsOneStream(t *testing.T) {
	t.Cleanup(paths.UseRoot(t.TempDir()))

	ran := stubAnchorctl(t)

	for _, help := range []string{"-h", "--h", "-help", "--help"} {
		for name := range verbs() {
			if name == "status" || name == "anchorctl" {
				continue // anchorctl's usage, which its own tests cover
			}

			want := "conflux " + name
			if name == "help" {
				want = "Commands"
			}

			*ran = ranAnchorctl{}

			out, errOut, code := capture(t, name, help)
			if code != ExitOK || errOut != "" || !strings.Contains(out, want) || ran.bin != "" {
				t.Errorf("conflux %s %s exited %d, passing %q through, printing\n%s\nand on stderr\n%s", name, help, code, ran.bin, out, errOut)
			}

			if strings.Contains(out, "anchorctl") {
				t.Errorf("conflux %s %s exposed anchorctl in help output:\n%s", name, help, out)
			}
		}

		if out, errOut, code := capture(t, help); code != ExitOK || errOut != "" || !strings.Contains(out, "Commands") || strings.Contains(out, "anchorctl") {
			t.Errorf("conflux %s exited %d, printing\n%s\nand on stderr\n%s", help, code, out, errOut)
		}
	}

	// Refused lifecycle verbs must stay refused through `conflux help <verb>` too, never
	// passing through to anchorctl's own help.
	for verb, replacement := range anchorLifecycleVerbs {
		*ran = ranAnchorctl{}
		out, errOut, code := capture(t, "help", verb)
		if code != ExitUsage || out != "" || ran.bin != "" || !strings.Contains(errOut, "conflux "+replacement) || strings.Contains(errOut, "anchorctl") {
			t.Errorf("conflux help %s exited %d (ran %q), stdout=%q stderr=%q", verb, code, ran.bin, out, errOut)
		}
	}

	if out, _, _ := capture(t, "up", "-h"); !strings.Contains(out, "enrolment API base URL") {
		t.Errorf("conflux up -h leaves its flags off stdout:\n%s", out)
	}

	// cert and the two cert commands that have commands of their own list them, and each of them
	// takes every word a flag set takes for help, as their commands do, and help besides.
	for _, cmd := range [][]string{{"cert"}, {"cert", "ca"}, {"cert", "p12"}} {
		for _, help := range []string{"help", "-h", "--h", "--help", "-help"} {
			args := append(slices.Clone(cmd), help)

			out, errOut, code := capture(t, args...)
			if code != ExitOK || errOut != "" || !strings.Contains(out, "Usage: conflux "+strings.Join(cmd, " ")) {
				t.Errorf("conflux %s exited %d, printing\n%s\nand on stderr\n%s", strings.Join(args, " "), code, out, errOut)
			}
		}
	}
}

// TestAMistakeIsSaidOnStderr: a flag a command does not take, an argument too many or too few,
// or a flag it cannot do without -- enrol's --manifest, or update's --dev beside the --yes that
// answers its question -- is a mistake, said on stderr with the usage beneath it, which
// leaves stdout to what the command was asked for. -h alone is answered on stdout
// (TestUsageIsOneStream), and an argument given to a command that takes flags alone is
// TestAStrayArgumentIsNamedAboveTheUsage's, but for one with its flags after it, which does not
// make it a flag's: `sudo conflux up mynet --taint mynet` would otherwise mint a network of its
// own. A word that is no flag's spelling, ---h, is the flag set's to refuse, as bad syntax, in
// observe, proxy, start and renew too, which look at their flags first. Not root, so a command
// that went on past its refusal is refused for privilege, not run.
func TestAMistakeIsSaidOnStderr(t *testing.T) {
	asRoot(t, false)

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"down", "--bogus"}, "flag provided but not defined: -bogus"},
		{[]string{"cert", "verify"}, "Usage: conflux cert verify"},
		{[]string{"enrol"}, "Usage: conflux enrol"},
		{[]string{"up", "mynet", "--taint", "mynet"}, "Usage: conflux up"},
		{[]string{"cert"}, "Usage: conflux cert"},
		{[]string{"cert", "ca"}, "Usage: conflux cert ca"},
		{[]string{"cert", "p12"}, "Usage: conflux cert p12"},
		{[]string{"observe", "---h"}, "bad flag syntax: ---h"},
		{[]string{"proxy", "---h", "8080=127.0.0.1:3000"}, "bad flag syntax: ---h"},
		{[]string{"start", "---x"}, "bad flag syntax: ---x"},
		{[]string{"renew", "---h"}, "bad flag syntax: ---h"},
		{[]string{"update", "--yes"}, "--yes answers the question --dev asks; give --dev too"},
	} {
		out, errOut, code := capture(t, c.args...)
		if code != ExitUsage || out != "" || !strings.Contains(errOut, c.says) || !strings.Contains(errOut, "conflux "+c.args[0]) {
			t.Errorf("conflux %s exited %d, printing\n%s\nand on stderr\n%s", strings.Join(c.args, " "), code, out, errOut)
		}
	}
}

// TestAStrayArgumentIsNamedAboveTheUsage: every command that takes no argument refuses one the
// same way -- the argument named on a line of its own, the usage beneath it, both on stderr --
// whichever verb was given it, and enrol given its --manifest too. A dash alone is an argument,
// and so is any word after the -- that ends the flags, a flag's spelling included: start, renew
// and observe, which look at their flags first, name each as every verb does, not as
// anchorctl's. Not root, so a command that went on past its refusal is refused for privilege,
// not run.
func TestAStrayArgumentIsNamedAboveTheUsage(t *testing.T) {
	asRoot(t, false)

	for _, args := range [][]string{
		{"up"}, {"install"}, {"down"}, {"uninstall"}, {"reset"}, {"serve"}, {"start"}, {"renew"}, {"update"},
		{"observe"}, {"seed"}, {"datanode"}, {"version"}, {"pair"}, {"enrol", "--manifest", "node.b64"},
	} {
		verb := args[0]

		for _, stray := range [][]string{{"stray"}, {"-"}, {"--", "-start"}} {
			typed := append(slices.Clone(args), stray...)
			got := stray[len(stray)-1]

			out, errOut, code := capture(t, typed...)
			if code != ExitUsage || out != "" ||
				!strings.Contains(errOut, "conflux "+verb+" takes no arguments, and got \""+got+"\"") ||
				!strings.Contains(errOut, "Usage: conflux "+verb) {
				t.Errorf("conflux %s exited %d, printing\n%s\nand on stderr\n%s", strings.Join(typed, " "), code, out, errOut)
			}
		}
	}
}

// TestTwoDashesEndTheFlags: -- ends the flags, as a flag set takes it, of the verbs with a flag
// set, start, renew, observe and proxy included, which look at their flags before their flag
// sets do, and of cert's commands. With nothing after it each of the four is the bare verb --
// start, renew and observe refused here for privilege alone, the command typed repeated, and
// proxy refused as bare proxy is, with no spec and no flag -- and a word after it is proxy's
// spec, served where it is one and refused as one where it is not, whatever it looks like: never
// a flag, and never anchorctl's.
func TestTwoDashesEndTheFlags(t *testing.T) {
	asRoot(t, false)
	stubAnchorctl(t)

	// No channel, as on the BSDs, so start reaches the privilege refusal whose retry line is the
	// one compared, rather than asking a channel nothing serves.
	was := controlPath
	controlPath = func() string { return "" }

	t.Cleanup(func() { controlPath = was })

	for _, verb := range []string{"start", "renew", "observe", "proxy"} {
		_, bare, bareCode := capture(t, verb)
		want := strings.Replace(bare, privcheck.Retry("conflux "+verb), privcheck.Retry("conflux "+verb+" --"), 1)

		if _, errOut, code := capture(t, verb, "--"); code != bareCode || errOut != want {
			t.Errorf("conflux %s -- exited %d, saying\n%s\nwhere bare it exits %d, saying\n%s", verb, code, errOut, bareCode, bare)
		}
	}

	typed := []string{"proxy", "--", "8080=127.0.0.1:3000"}
	if _, errOut, code := capture(t, typed...); code != ExitDenied || !strings.Contains(errOut, privcheck.Retry("conflux "+strings.Join(typed, " "))) {
		t.Errorf("conflux %s exited %d, saying\n%s", strings.Join(typed, " "), code, errOut)
	}

	for _, typed := range [][]string{{"proxy", "8080=127.0.0.1:3000", "--", "--bogus"}, {"proxy", "-"}} {
		spec := typed[len(typed)-1]

		if _, errOut, code := capture(t, typed...); code != ExitError || !strings.Contains(errOut, "\""+spec+"\" is not PORT[/NETWORK]=BACKEND") {
			t.Errorf("conflux %s exited %d, saying\n%s", strings.Join(typed, " "), code, errOut)
		}
	}

	// A cert command's every word after -- is an argument, in the order given, not only the
	// first: show's -h a file to show, after a.pem, which is not there, and fingerprint's --bogus
	// a file to read, after a key that is.
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")

	if _, errOut, code := capture(t, "cert", "genkey", "--alg", "ed25519", "--out", key); code != ExitOK {
		t.Fatalf("conflux cert genkey exited %d, saying\n%s", code, errOut)
	}

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"cert", "show", "--", filepath.Join(dir, "a.pem"), "-h"}, "a.pem"},
		{[]string{"cert", "fingerprint", "--", key, "--bogus"}, "--bogus"},
	} {
		if out, errOut, code := capture(t, c.args...); code != ExitError || out != "" || !strings.Contains(errOut, c.says) {
			t.Errorf("conflux %s exited %d, printing\n%s\nand on stderr\n%s", strings.Join(c.args, " "), code, out, errOut)
		}
	}
}

// TestTheUsageSaysWhatACommandReaches: uninstall's summary and usage say it removes conflux
// itself; renew's usage, and its refusal with nothing running, that it renews an observer as
// it does an anchor, which is what a machine that only observes runs; and observe's flag
// listing includes --api.
func TestTheUsageSaysWhatACommandReaches(t *testing.T) {
	if s := verbs()["uninstall"].summary; !strings.Contains(s, "and conflux") {
		t.Errorf("uninstall's summary leaves conflux out: %q", s)
	}

	for verb, want := range map[string]string{
		"uninstall": "conflux binary",
		"renew":     "observer",
		"observe":   "-api string",
	} {
		if out, _, _ := capture(t, verb, "-h"); !strings.Contains(out, want) {
			t.Errorf("conflux %s -h does not say %q:\n%s", verb, want, out)
		}
	}

	d := pathstest.Root(t)

	if err := config.Save(d, &config.Config{Mode: config.ModeObserve, Taints: []string{"t"}}); err != nil {
		t.Fatal(err)
	}

	if err := config.SaveManifest(d, config.Envelope("a manifest")); err != nil {
		t.Fatal(err)
	}

	_, said := captureUI(t)

	if code := renewNow(t.Context(), d); code != ExitUnavailable || !strings.Contains(said.String(), "observer") {
		t.Errorf("renew with nothing running exited %d, saying nothing of the observer:\n%s", code, said.String())
	}
}

func TestVersionNamesTheAnchorBuild(t *testing.T) {
	out, _, code := capture(t, "version")
	if code != ExitOK {
		t.Fatalf("version exited %d", code)
	}

	if !strings.Contains(out, "conflux") {
		t.Errorf("version does not name conflux:\n%s", out)
	}

	if anchor.Supported && !strings.Contains(out, anchor.SetID()) {
		t.Errorf("version does not name the anchor set, which a bug report needs:\n%s", out)
	}
}

// TestStatusWithNoConfigExits78: the code the systemd unit keys
// RestartPreventExitStatus on, so a registered service with no configuration stops
// rather than restarting forever.
func TestStatusWithNoConfigExits78(t *testing.T) {
	t.Cleanup(paths.UseRoot(t.TempDir()))

	_, _, code := capture(t, "status")
	if code != ExitNoConfig {
		t.Errorf("status with no configuration exited %d, want %d", code, ExitNoConfig)
	}
}

// TestStatusUnreadableIsRefusedForPrivilege: an account that cannot read the configuration is
// told, as pass-through tells it of the token, to run status again with privilege: exit 13,
// not a bare permission error and exit 1.
func TestStatusUnreadableIsRefusedForPrivilege(t *testing.T) {
	t.Cleanup(paths.UseRoot(t.TempDir()))

	was := statusConfig
	t.Cleanup(func() { statusConfig = was })

	statusConfig = func(d paths.Dirs) (*config.Config, error) {
		return nil, &fs.PathError{Op: "open", Path: d.ConfigFile(), Err: fs.ErrPermission}
	}

	_, errOut, code := capture(t, "status")
	if want := privcheck.Retry("conflux status"); code != ExitDenied || !strings.Contains(errOut, want) {
		t.Errorf("status unable to read the configuration exited %d, saying\n%s\nwant %d and %q", code, errOut, ExitDenied, want)
	}
}

// TestStatusSaysWhereTheDaemonExports: `anchorctl export` changes the running daemon's export
// and not conflux.json, so where the two disagree status says what the daemon is doing -- the
// collector it exports to, or that it exports nothing -- and where they agree, nothing more.
func TestStatusSaysWhereTheDaemonExports(t *testing.T) {
	configured := &config.Config{Export: &config.Export{Enabled: true, Endpoint: "a.example:4317", Flows: true}}
	none := &config.Config{}

	for _, tc := range []struct {
		name   string
		cfg    *config.Config
		daemon string
		says   []string
		not    []string
	}{
		{"turned off", configured, "not exporting\n", []string{"not exporting"}, nil},
		{
			"pointed elsewhere", configured,
			"exporting to  b.example:4317\n  signals     flows\n  set by      anchorctl export\n",
			[]string{"b.example:4317", "runtime override"}, []string{"anchorctl"},
		},
		{
			"turned on", none,
			"exporting to  b.example:4317\n  signals     flows\n  set by      anchorctl export\n",
			[]string{"b.example:4317"}, nil,
		},
		{
			"as configured", configured,
			"exporting to  a.example:4317\n  signals     flows\n  set by      config file\n",
			[]string{"set by config file"}, []string{"exports to", "not exporting"},
		},
		{"none, as configured", none, "not exporting\n", nil, []string{"not exporting"}},
	} {
		out, _ := captureUI(t)

		reportExport(tc.cfg, &daemonAnswers{asked: true, export: tc.daemon})

		for _, s := range tc.says {
			if !strings.Contains(out.String(), s) {
				t.Errorf("%s: status should say %q:\n%s", tc.name, s, out.String())
			}
		}

		for _, s := range tc.not {
			if strings.Contains(out.String(), s) {
				t.Errorf("%s: status should not say %q:\n%s", tc.name, s, out.String())
			}
		}
	}
}

// TestProxyTellsItsFlagsFromItsSpecs: conflux proxy's specs and flags come in any order, and
// splitFlags tells them apart as proxy's flag set does, asking it of each flag whether it takes a
// value (isBoolFlag). A flag that does -- --uplink, --subnet, --lan-discovery, a tristate written
// as a value, and --export -- takes the next word, so a device path, a prefix, a yes, no or auto,
// or a collector is not read as a spec; a switch -- the negations, the exits, the observer's --
// takes none, so a spec after it stays one. Each is proxy's own, so none is the first flag not
// proxy's (foreign), which proxy refuses, pointing at anchorctl's proxy; and every flag, with the
// value it takes, is left for the flag set to parse, in the order given.
func TestProxyTellsItsFlagsFromItsSpecs(t *testing.T) {
	const spec = "8080=127.0.0.1:3000"

	for _, c := range []struct {
		args  []string
		specs []string // nil for spec alone
	}{
		{args: []string{"--uplink", "/dev/ttyUSB0", spec}},
		{args: []string{spec, "--uplink=/dev/ttyUSB0:115200"}},
		{args: []string{"--no-uplink", spec}},
		{args: []string{"--subnet", "10.0.0.0/24", spec}},
		{args: []string{spec, "--serve-exit", "--gateway", "--no-subnet"}},
		{args: []string{"--use-exit", "--no-serve-exit", "--no-gateway", spec}},
		{args: []string{"--lan-discovery", "no", spec}},
		{args: []string{spec, "--lan-discovery=yes"}},
		{args: []string{"--lan-discovery", "auto", spec}},
		{args: []string{"--fallback-listen", ":443", "--fallback-domain", "fb.example.com", "--fallback-path", "/veil", "--fallback-advertise", "tls://fb.example.com:443", "--fallback-after", "5s", spec}},
		{args: []string{"--fallback-cert", "/a.pem", "--fallback-key", "/k.pem", "--fallback-peers", "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@tls://fb.example:443", spec}},
		{args: []string{"--no-fallback-listen", "--no-fallback-peers", "--no-fallback-domain", "--no-fallback-cert", "--no-fallback-path", "--no-fallback-advertise", "--no-fallback-after", spec}},
		{
			args:  []string{"--export", "c:4317", spec, "--observe-loopback", "53/udp=127.0.0.1:53"},
			specs: []string{spec, "53/udp=127.0.0.1:53"},
		},
	} {
		if c.specs == nil {
			c.specs = []string{spec}
		}

		flags, specs, foreign := splitFlags(newProxyFlags().fs, c.args)

		if foreign != "" {
			t.Errorf("%v: %q is not one of conflux proxy's", c.args, foreign)
		}

		if !slices.Equal(specs, c.specs) {
			t.Errorf("%v: specs %v, want %v", c.args, specs, c.specs)
		}

		// The flags are every word that is not a spec, each value after its flag.
		want := slices.DeleteFunc(slices.Clone(c.args), func(a string) bool { return slices.Contains(c.specs, a) })
		if !slices.Equal(flags, want) {
			t.Errorf("%v: flags %v, want %v", c.args, flags, want)
		}
	}
}

// TestSubnetsAreKeptOrCleared: no flag keeps what is configured, as every re-run of
// up and proxy does; --no-subnet is the way back, and the two together contradict.
func TestSubnetsAreKeptOrCleared(t *testing.T) {
	cfg := config.Config{Subnets: []string{"10.0.0.0/24"}}

	if err := chooseSubnets(&cfg, nil, false); err != nil || len(cfg.Subnets) != 1 {
		t.Errorf("no flag: subnets are %v (%v), want the configured one kept", cfg.Subnets, err)
	}

	if err := chooseSubnets(&cfg, []string{"eth1", "eth1"}, false); err != nil || len(cfg.Subnets) != 1 || cfg.Subnets[0] != "eth1" {
		t.Errorf("--subnet eth1 twice: subnets are %v (%v)", cfg.Subnets, err)
	}

	if err := chooseSubnets(&cfg, nil, true); err != nil || len(cfg.Subnets) != 0 {
		t.Errorf("--no-subnet: subnets are %v (%v)", cfg.Subnets, err)
	}

	if err := chooseSubnets(&cfg, []string{"eth1"}, true); err == nil {
		t.Error("--subnet and --no-subnet were both accepted")
	}
}

// TestUplinkFDIsExplainedRatherThanPassed: a descriptor is adopted from whatever
// started the daemon, and conflux's supervisor starts anchord with none, so the
// form has to be refused here rather than fail as "bad file descriptor" from a
// child process.
func TestUplinkFDIsExplainedRatherThanPassed(t *testing.T) {
	var cfg config.Config

	err := chooseUplink(&cfg, "fd:3", false)
	if err == nil {
		t.Fatal("chooseUplink accepted fd:3")
	}

	if !strings.Contains(err.Error(), "/dev/ttyUSB0") || strings.Contains(err.Error(), "anchorctl") {
		t.Errorf("the refusal should suggest /dev/ttyUSB0 without naming anchorctl; it said:\n%s", err)
	}

	if cfg.Uplink != "" {
		t.Errorf("a refused uplink was still stored: %q", cfg.Uplink)
	}
}

// TestUplinkFlagsContradict, and TestNoUplinkClears: a machine on a cable has to be
// able to go back to the host's network, and the two flags cannot both be meant.
func TestUplinkFlagsContradict(t *testing.T) {
	var cfg config.Config

	if err := chooseUplink(&cfg, "/dev/ttyUSB0", true); err == nil {
		t.Error("--uplink and --no-uplink were both accepted")
	}
}

func TestNoUplinkClears(t *testing.T) {
	cfg := config.Config{Uplink: "/dev/ttyUSB0:115200"}

	if err := chooseUplink(&cfg, "", true); err != nil {
		t.Fatalf("--no-uplink: %v", err)
	}

	if cfg.Uplink != "" {
		t.Errorf("uplink is still %q", cfg.Uplink)
	}

	// And no flag at all keeps what is configured, the same rule the overlay
	// address follows.
	cfg.Uplink = "/dev/ttyUSB0:115200"

	if err := chooseUplink(&cfg, "", false); err != nil || cfg.Uplink != "/dev/ttyUSB0:115200" {
		t.Errorf("a second up without --uplink changed it to %q (%v)", cfg.Uplink, err)
	}
}

// TestRenewRefusesAnchorctlFlags: conflux renew takes no arguments, and anchorctl's
// takes -cred. The overlap is resolved by shape, like proxy's, rather than by
// shadowing anchorctl's renew out of reach.
func TestRenewRefusesAnchorctlFlags(t *testing.T) {
	for _, args := range [][]string{
		{"renew", "-cred", "/tmp/c"},
		{"renew", "-cred=/tmp/c"},
		{"renew", "-inline"},
	} {
		_, errOut, code := capture(t, args...)

		if code != ExitUsage {
			t.Errorf("%v exited %d, want %d", args, code, ExitUsage)
		}

		if !strings.Contains(errOut, "unknown flag") || strings.Contains(errOut, "anchorctl") {
			t.Errorf("%v should refuse unknown flag without naming anchorctl; it said:\n%s", args, errOut)
		}
	}
}

func TestPeersFlagsContradict(t *testing.T) {
	var cfg config.Config

	if err := choosePeers(&cfg, []string{"genesis.veilnet.com.au:4700"}, true); err == nil {
		t.Error("--peers and --no-peers were both accepted")
	}
}

// TestNoPeersClears and, more importantly, that no flag at all leaves the list
// empty: empty is what makes anchorctl take bootstrap from the manifest, so an
// invented default here would quietly override the issuer's own nodes.
func TestNoPeersClears(t *testing.T) {
	cfg := config.Config{Peers: []string{"genesis.veilnet.com.au:4700"}}

	if err := choosePeers(&cfg, nil, true); err != nil {
		t.Fatalf("--no-peers: %v", err)
	}

	if len(cfg.Peers) != 0 {
		t.Errorf("peers are still %v", cfg.Peers)
	}

	var fresh config.Config

	if err := choosePeers(&fresh, nil, false); err != nil || len(fresh.Peers) != 0 {
		t.Errorf("up with no --peers invented %v (%v)", fresh.Peers, err)
	}
}

func TestPeersAreValidatedBeforeTheyReachAnchor(t *testing.T) {
	var cfg config.Config

	for _, bad := range []string{
		"genesis.veilnet.com.au", "a,b:4700", ":4700", "host:notaport", "host:65536",
		"anchorabc@203.0.113.9:4700", // not an AnchorID anchor could parse
	} {
		if err := choosePeers(&cfg, []string{bad}, false); err == nil {
			t.Errorf("peer %q was accepted", bad)
		}
	}

	good := []string{
		"genesis.veilnet.com.au:4700", "[::1]:4700",
		"anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@203.0.113.9:4700",
		"ANCHORAAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPQ@203.0.113.9:4700",
	}
	if err := choosePeers(&cfg, good, false); err != nil {
		t.Errorf("peers %v were refused: %v", good, err)
	}
}

// TestIPv4IsAskedOnce: a machine that has answered, including "none", is not asked
// again, and one that has not is asked -- or refused where nobody can answer.
func TestIPv4IsAskedOnce(t *testing.T) {
	in := ui.In
	ui.In = strings.NewReader("")

	t.Cleanup(func() { ui.In = in })

	none, addr := "", "10.128.0.7/24"

	for name, tc := range map[string]struct {
		have    *string
		flag    string
		noFlag  bool
		want    *string
		refused bool
	}{
		"declined stays declined": {have: &none, want: &none},
		"an address stays":        {have: &addr, want: &addr},
		"the flag replaces it":    {have: &none, flag: addr, want: &addr},
		"--no-ipv4 declines":      {have: &addr, noFlag: true, want: &none},
		"both flags":              {flag: addr, noFlag: true, refused: true},
		"never asked, no tty":     {refused: true},
		"a bare address is a /32": {flag: "10.128.0.7", want: func() *string { v := "10.128.0.7"; return &v }()},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Config{IPv4: tc.have}

			err := chooseIPv4(&cfg, tc.flag, tc.noFlag)

			switch {
			case tc.refused:
				if err == nil {
					t.Errorf("accepted, ipv4 = %v", cfg.IPv4)
				}
			case err != nil:
				t.Errorf("refused: %v", err)
			case cfg.IPv4 == nil || *cfg.IPv4 != *tc.want:
				t.Errorf("ipv4 = %v, want %q", cfg.IPv4, *tc.want)
			}
		})
	}
}

// TestLANDiscoveryTristate covers the three answers and the two rules that are not
// obvious from them: an absent flag keeps what is configured, because that is how
// every other re-run of up keeps its settings, and typing auto is the way back from
// a persisted yes or no -- the job the --no-x negations do for the toggles.
func TestLANDiscoveryTristate(t *testing.T) {
	yes, no := true, false

	for _, tc := range []struct {
		name    string
		typed   bool
		value   string
		current *bool
		want    *bool
	}{
		{"absent keeps a persisted yes", false, "auto", &yes, &yes},
		{"absent keeps a persisted no", false, "auto", &no, &no},
		{"absent keeps auto", false, "auto", nil, nil},
		{"yes sets yes", true, "yes", nil, &yes},
		{"no sets no", true, "no", &yes, &no},
		{"auto is the way back", true, "auto", &yes, nil},
		{"case and space are forgiven", true, " YES ", nil, &yes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			typed := map[string]bool{}
			if tc.typed {
				typed["lan-discovery"] = true
			}

			got, err := chooseTristate("lan-discovery", typed, tc.value, tc.current)
			if err != nil {
				t.Fatalf("chooseTristate: %v", err)
			}

			switch {
			case tc.want == nil && got != nil:
				t.Errorf("got %v, want auto", *got)
			case tc.want != nil && got == nil:
				t.Errorf("got auto, want %v", *tc.want)
			case tc.want != nil && *got != *tc.want:
				t.Errorf("got %v, want %v", *got, *tc.want)
			}
		})
	}

	if _, err := chooseTristate("lan-discovery",
		map[string]bool{"lan-discovery": true}, "maybe", nil); err == nil {
		t.Error("a value that is not yes, no or auto should be refused")
	}
}

// TestTheCollisionsAreTheDocumentedOnes is the guard on the whole two-surface design, read off
// the embedded anchorctl, because prose that nothing checks drifts.
//
// conflux keeps a closed set of names and passes everything else through. If a future anchor
// adds a command called "up", it would silently become unreachable -- conflux would answer it
// and the user would never learn that anchorctl had one. This fails CI on that day instead:
// the names both have are exactly the documented collisions, each resolved in its own verb and
// in help, as a set rather than a count, so a new one fails here with its name. The commands
// conflux refuses to pass through are still anchorctl's, or the refusal guards nothing. And
// anchor's realm control -- blocking a member, moving its compartments or its served networks,
// asking how it is -- is anchorctl's and reaches it unchanged: no conflux verb shadows it and
// none of it is refused as a lifecycle command.
func TestTheCollisionsAreTheDocumentedOnes(t *testing.T) {
	anchortest.Require(t)

	bin, done, _, err := libexec.ForUsage(paths.Dirs{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("ForUsage: %v", err)
	}
	t.Cleanup(done)

	theirs := anchorctlCommands(t, bin)

	var shared []string

	for name := range verbs() {
		if theirs[name] {
			shared = append(shared, name)
		}
	}

	sort.Strings(shared)

	want := []string{"observe", "proxy", "renew", "start", "status"}
	if !slices.Equal(shared, want) {
		t.Errorf("conflux and anchorctl share %v, and the code accounts for %v.\n"+
			"  Rename conflux's, or resolve the new collision the way the others are, then update\n"+
			"  internal/cli/cli.go and docs/commands.md.",
			shared, want)
	}

	// Every pass-through command advertised in help.go's nodeCommands must exist in the embedded
	// binary and must not be shadowed by conflux's own verbs or refused lifecycle verbs.
	for line := range strings.Lines(nodeCommands) {
		if !strings.HasPrefix(line, "  ") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		name := fields[0]
		if !theirs[name] {
			t.Errorf("help advertises pass-through command %q, which is not in the embedded binary", name)
		}

		if _, ours := verbs()[name]; ours {
			t.Errorf("help advertises %q as a pass-through command, but it is shadowed by conflux's verbs()", name)
		}

		if _, refused := anchorLifecycleVerbs[name]; refused {
			t.Errorf("help advertises %q as a pass-through command, but it is refused by anchorLifecycleVerbs", name)
		}
	}

	for name := range anchorLifecycleVerbs {
		if !theirs[name] {
			t.Errorf("conflux refuses to pass %q through, but anchorctl has no such command any more", name)
		}
	}

	for _, name := range []string{
		"nodes",
		"block", "unblock", "blocks", "refusals", "taints", "subnets", "telemetry",
		"kill-flows", "rekey", "snapshot",
		"policy-rules", "rate-limits", "residency", "canary",
		"active-defense", "host-defense", "crypto-gate", "dns",
		"data", "data-acl", "data-freeze",
		"forward",
		"quarantine", "unquarantine", "quarantines",
		"jit", "revoke-jit", "jits",
	} {
		if !theirs[name] {
			t.Errorf("anchorctl has no %q command; docs/commands.md and conflux help name it", name)
		}

		if _, ours := verbs()[name]; ours {
			t.Errorf("conflux's %q shadows anchorctl's realm control or data command", name)
		}

		if _, refused := anchorLifecycleVerbs[name]; refused {
			t.Errorf("conflux refuses to pass %q through", name)
		}

		// Its usage answers with nothing running, which is where pass-through sends a -h.
		if out, err := exec.Command(bin, name, "-h").CombinedOutput(); err != nil {
			t.Errorf("anchorctl %s -h: %v\n%s", name, err, out)
		}
	}
}

// TestARefusalForPrivilegeRepeatsTheCommand: what somebody copies out of the refusal
// is what they typed, flags and all. `sudo conflux up` without the --taint mints a
// different network, and without the --ipv4 asks a question the flag had answered.
func TestARefusalForPrivilegeRepeatsTheCommand(t *testing.T) {
	// The account that is refused, whatever this one is: a root CI runner would otherwise
	// skip this, and the Linux job fails on any skip.
	asRoot(t, false)

	_, errOut, code := capture(t, "up", "--taint", "my net", "--ipv4", "10.128.0.7/24")

	if code != ExitDenied {
		t.Errorf("exited %d, want %d", code, ExitDenied)
	}

	if want := "conflux up --taint 'my net' --ipv4 10.128.0.7/24"; !strings.Contains(errOut, want) {
		t.Errorf("the refusal should say %q; it said:\n%s", want, errOut)
	}
}

// TestTheInterfaceIsNamedOnlyWhereItIsHonoured: Linux and Windows make the interface
// they are asked for, and macOS and the BSDs number their own unless asked for one of
// theirs. A status line naming veil0 on a Mac names nothing ifconfig can find.
func TestTheInterfaceIsNamedOnlyWhereItIsHonoured(t *testing.T) {
	for _, tc := range []struct {
		goos, name string
		named      bool
	}{
		{"linux", "veil0", true},
		{"windows", "veil0", true},
		{"darwin", "veil0", false},
		{"darwin", "utun7", true},
		{"darwin", "utun", false},
		{"freebsd", "veil0", false},
		{"freebsd", "tun3", true},
		{"openbsd", "tun0", true},
		{"openbsd", "utun1", false},
	} {
		got := interfaceLine(tc.goos, tc.name, "")

		if named := got == tc.name; named != tc.named {
			t.Errorf("%s, %q: %q", tc.goos, tc.name, got)
		}
	}
}

// TestTheInterfaceIsWhatTheAnchorSaysItHolds: once the anchor runs, its status names the
// interface it holds, as the platform named it, and that is the name shown, whatever was
// asked for. Asked for nothing, a machine that is not running says the anchor names its
// own where the platform lets it, and the unit it takes where it does not.
func TestTheInterfaceIsWhatTheAnchorSaysItHolds(t *testing.T) {
	for _, goos := range []string{"linux", "windows", "darwin", "freebsd"} {
		if got := interfaceLine(goos, "", "utun4"); got != "utun4" {
			t.Errorf("%s, reported utun4: %q", goos, got)
		}
		if got := interfaceLine(goos, "veil0", "anchorlh2av6spu"); got != "anchorlh2av6spu" {
			t.Errorf("%s, asked veil0, reported anchorlh2av6spu: %q", goos, got)
		}
	}

	for goos, want := range map[string]string{
		"linux":   "the anchor's own name: anchor and the start of its ID",
		"windows": "the anchor's own name: anchor and the start of its ID",
		"darwin":  "the first free utunN, which darwin numbers itself",
		"openbsd": "the first free tunN, which openbsd numbers itself",
	} {
		if got := interfaceLine(goos, "", ""); got != want {
			t.Errorf("%s, asked for nothing: %q, want %q", goos, got, want)
		}
	}
}

// credentialFrom decodes a manifest document for the taint tests below.
func credentialFrom(t *testing.T, doc string) *enrol.Manifest {
	t.Helper()

	m, err := enrol.Decode(config.Envelope(base64.StdEncoding.EncodeToString([]byte(doc))))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	return m
}

// TestTaintsAreAskedForOrChecked: before enrolment --taint is the request, and conflux
// mints one rather than ask for none; once a credential is held its taints are the
// machine's for good, so --taint may only restate them, and conflux.json follows them.
func TestTaintsAreAskedForOrChecked(t *testing.T) {
	captureUI(t)

	const granted = "brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"

	alpha := credentialFrom(t, alphaDoc)
	commons := credentialFrom(t, strings.Replace(alphaDoc, `["`+granted+`"]`, "[]", 1))
	guardian := credentialFrom(t, guardianDoc)

	for name, tc := range map[string]struct {
		configured, given []string
		held              *enrol.Manifest
		want              []string // nil with mint: a fresh one
		mint, refused     bool
	}{
		"first machine: minted":         {mint: true},
		"joining: the taint given":      {given: []string{"office", "office"}, want: []string{"office"}},
		"not enrolled yet: kept":        {configured: []string{"office"}, want: []string{"office"}},
		"not enrolled yet: replaced":    {configured: []string{"office"}, given: []string{"lab"}, want: []string{"lab"}},
		"enrolled: restated":            {configured: []string{granted}, given: []string{granted}, held: alpha, want: []string{granted}},
		"enrolled: nothing said":        {configured: []string{granted}, held: alpha, want: []string{granted}},
		"enrolled: config lost":         {held: alpha, want: []string{granted}},
		"enrolled: another taint":       {configured: []string{granted}, given: []string{"other"}, held: alpha, refused: true},
		"enrolled before taints":        {configured: []string{"office"}, held: commons, refused: true},
		"enrolled before taints, asked": {given: []string{"office"}, held: commons, refused: true},
		"issued none, configured else":  {configured: []string{"stale"}, held: guardian, refused: true},
		"issued none, nothing asked":    {held: guardian, want: nil},
		"a name anchor refuses":         {given: []string{"a@b"}, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{Mode: config.ModeTUN, Taints: tc.configured}

			err := chooseTaints(cfg, tc.given, tc.held)

			switch {
			case tc.refused:
				if err == nil {
					t.Fatalf("accepted; taints are %v", cfg.Taints)
				}

				return
			case err != nil:
				t.Fatalf("refused: %v", err)
			case tc.mint:
				if len(cfg.Taints) != 1 || config.ValidateTaint(cfg.Taints[0]) != nil {
					t.Errorf("taints = %v, want one freshly minted", cfg.Taints)
				}
			case !slices.Equal(cfg.Taints, tc.want):
				t.Errorf("taints = %v, want %v", cfg.Taints, tc.want)
			}
		})
	}
}

// TestASetListReplacesASubnetOrder: a member's Subnets order is served in place of the
// configured list from every start, until the operator sets the list again -- the last
// set wins -- and status says whose list is being served.
func TestASetListReplacesASubnetOrder(t *testing.T) {
	d := pathstest.Root(t)

	orderFile := paths.SubnetsOrderFile(d.AnchorDir())

	// What it says is printed to a terminal, and written by whoever could write the file.
	order := `{"subnets": ["10.9.0.0/24@lab", "\u001b]0;owned\u0007eth9"], "by": "anchorordererexample\u001b[2J", "at": "2026-10-06T09:00:00Z"}`
	orderSubnets(t, d.AnchorDir(), order)

	shown, _ := captureUI(t)

	reportSubnets(d, &config.Config{Subnets: []string{"eth1"}})

	if s := shown.String(); !strings.Contains(s, "10.9.0.0/24@lab") || !strings.Contains(s, "anchorordererexample") ||
		strings.Contains(s, "eth1") || strings.Contains(s, "\x1b") {
		t.Errorf("status should show the order's list and who set it, not conflux.json's, and nothing to steer a terminal:\n%q", s)
	}

	// A copy in the other anchor directory goes too, or the next anchord given that one
	// would serve it again.
	orderSubnets(t, d.RootAnchorDir(), order)

	if err := dropSubnetsOrder(d); err != nil {
		t.Fatalf("dropSubnetsOrder: %v", err)
	}

	for _, f := range []string{orderFile, paths.SubnetsOrderFile(d.RootAnchorDir())} {
		if _, err := os.Stat(f); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the order is still in force after the list was set: %v", err)
		}
	}

	// One anchor cannot read is one it will not start on, and setting the list clears it.
	if err := os.WriteFile(orderFile, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := dropSubnetsOrder(d); err != nil {
		t.Errorf("dropSubnetsOrder refused an order it could not read: %v", err)
	}

	if _, err := os.Stat(orderFile); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an unreadable order is still in force after the list was set: %v", err)
	}

	// Nothing to replace is not an error.
	if err := dropSubnetsOrder(d); err != nil {
		t.Errorf("dropSubnetsOrder with no order: %v", err)
	}
}

// TestFIPSRefusal: a build against a frozen module refuses to run with FIPS 140-3 mode
// switched off, and nothing else is refused: not the mode on, and not a build against the
// toolchain's own tree, which OpenBSD's is.
func TestFIPSRefusal(t *testing.T) {
	for _, c := range []struct {
		module  string
		enabled bool
		refused bool
	}{
		{"v1.26.0", true, false},
		{"v1.26.0", false, true},
		{"latest", true, false},
		{"latest", false, false},
	} {
		err := fipsRefusal(c.module, c.enabled)
		if (err != nil) != c.refused {
			t.Errorf("fipsRefusal(%q, %v) = %v, want refused %v", c.module, c.enabled, err, c.refused)
		}

		if err != nil && !strings.Contains(err.Error(), "GODEBUG") {
			t.Errorf("the refusal %q does not name GODEBUG, which is the way out", err)
		}
	}
}
