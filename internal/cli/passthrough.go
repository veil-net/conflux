package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/privcheck"
	"github.com/veil-net/conflux/internal/ui"
)

// passthrough hands an argument vector to anchorctl exactly as it arrived.
//
// Not one token is parsed. conflux supplies the connection details through the
// environment instead of injecting flags, because anchorctl resolves the socket as
// firstNonEmpty(-socket, global -socket, ANCHOR_SOCKET) -- so a flag the user typed
// still beats conflux's environment, and there is never an argv to rewrite.
//
// On Unix the process is replaced outright. That gives perfect stdio, the child's
// exit code without translation, signals delivered to the right process, and
// nothing left in `ps` pretending to be a wrapper. Usage and a socket the user named take an
// anchorctl that makes nothing of conflux's (anchorctlAside), which is replaced by too, unless
// it is a temporary copy.
func passthrough(args []string) int {
	// `help` reaches no daemon, and a daemon the user named themselves is not conflux's:
	// nothing of conflux's is needed for either, so nothing is made, and none of
	// connectionDetails' checks apply. Usage alone of anchorctl's commands needs nothing
	// running: keygen, issue and inspect, which it groups under "no anchor needed", need no
	// *anchor*, but are still RPCs to the daemon, which mints the identity and derives the
	// id; help is answered by Go's flag package before anything dials.
	if (len(args) > 0 && args[0] == "help") || namesSocket(args) || os.Getenv(anchorctl.SocketEnv) != "" {
		return anchorctlAside(paths.Default(), args, os.Environ())
	}

	d := activeDirs()

	// A help flag anywhere may be a request for usage (`conflux block -h`) or a string
	// flag's value (`conflux block -target X -reason -h`). Probe silently whether a live
	// daemon socket and readable token exist (never calling connectionDetails, which prints
	// stderr errors); if reachable, pass through via anchorctlAside with
	// ANCHOR_SOCKET/ANCHORD_TOKEN so value uses reach the daemon without extracting into
	// d.Libexec() when it is absent or incomplete. Otherwise fall back cleanly to
	// anchorctlAside against os.Environ(), which writes nothing on disk.
	if slices.ContainsFunc(args, helpFlag) {
		if d.Root != paths.EphemeralRoot() || daemon.IsLiveReady(d) {
			if _, err := os.Stat(d.Socket()); err == nil {
				if token, err := readToken(d); err == nil {
					env := (&anchorctl.Ctl{Socket: d.Socket(), Token: token}).PassthroughEnv()

					return anchorctlAside(d, args, env)
				}
			}
		}

		return anchorctlAside(paths.Default(), args, os.Environ())
	}

	if d.Root == paths.EphemeralRoot() && !daemon.IsLiveReady(d) {
		return fail(errEphemeralStarting)
	}

	token, code := connectionDetails(d, args)
	if code != ExitOK {
		return code
	}

	// Only once there is something to talk to. Extracting first made the directories
	// uninstall had removed, and 50-odd MB in them, on a machine with nothing running, and
	// failed for an account that cannot write them before saying what was wrong.
	tools, err := toolsFor(d)
	if err != nil {
		return fail(err)
	}

	env := (&anchorctl.Ctl{Socket: d.Socket(), Token: token}).PassthroughEnv()

	return anchorctlExec(tools.Anchorctl, args, env)
}

// anchorctlAside hands over to anchorctl via libexec.ForUsage against d, which makes
// nothing of the installation's: an intact extraction where one exists, else an in-memory
// copy on Linux, else a temporary copy removed after. In place of conflux, as every
// pass-through is, where that anchorctl outlasts this process: a whole extraction, or one
// in memory. A temporary copy is removed once anchorctl has finished with it, so that one
// alone runs as a child, which is passed env.
func anchorctlAside(d paths.Dirs, args, env []string) int {
	bin, done, temporary, err := libexec.ForUsage(d)
	if err != nil {
		return fail(err)
	}
	defer done()

	if !temporary {
		return anchorctlExec(bin, args, env)
	}

	return anchorctlRun(bin, args, env)
}

// connectionDetails reads the token, and intercepts the one failure anchorctl
// cannot advise on.
//
// Its own answer to a socket with no daemon behind it asks whether anchord is running
// there, which is right for anchor and no help to somebody holding conflux, who never
// started anchord and is not meant to. Everything else, including anchorctl's
// genuinely good explanations of every other refusal, passes through untouched.
func connectionDetails(d paths.Dirs, args []string) (string, int) {
	if _, err := os.Stat(d.Socket()); errors.Is(err, fs.ErrNotExist) {
		ui.Errf("nothing is running here.\n\n"+
			"  conflux start                       Start from an existing configuration\n"+
			configureHint+"\n\n"+
			"  (the control socket would be %s)", d.Socket())

		return "", ExitUnavailable
	}

	token, err := readToken(d)
	if errors.Is(err, fs.ErrPermission) {
		ui.Errf("%s is not readable.\n  try:  %s",
			d.TokenFile(), privcheck.Retry(typed("conflux", args...)))

		return "", ExitDenied
	}

	// Any other failure is a daemon that is up with its token gone. Let anchorctl
	// produce the error; it may still work from the user's own environment.
	return token, ExitOK
}

// wantsUsage reports whether this invocation is only asking what a command takes: help
// as the command, or a help flag (helpFlag) anywhere. Not help anywhere at all, which is as
// likely a flag's value -- `block -target X -reason help` -- as a request.
func wantsUsage(args []string) bool {
	return len(args) > 0 && args[0] == "help" || slices.ContainsFunc(args, helpFlag)
}

// namesSocket reports whether the user supplied their own -socket, in any of the
// spellings Go's flag package accepts (flagName).
func namesSocket(args []string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		n, _ := flagName(a)

		return n == "socket"
	})
}

// runEscapeHatch is `conflux anchorctl ...`: the always-unambiguous way to reach a
// command conflux shadows, or one it refuses to pass through.
func runEscapeHatch(_ context.Context, args []string) int {
	args = afterDashes(args)

	if len(args) == 0 {
		args = []string{"help"}
	}

	return passthrough(args)
}

// afterDashes is the words given to help or to the escape hatch, its only callers, each of which
// takes a command to name, with a leading "--" passed over: `help -- up` is up's usage, and
// "conflux anchorctl -- proxy -add ..." is a spelling people will try, where the separator is
// noise once it has done its job at the shell.
func afterDashes(args []string) []string {
	if len(args) > 0 && args[0] == "--" {
		return args[1:]
	}

	return args
}

// runCtl builds a Ctl for conflux's own use, against conflux's own daemon. Its token
// is empty when there is none to read, which is a daemon that is not running.
func runCtl(d paths.Dirs) (*anchorctl.Ctl, error) {
	tools, err := toolsFor(d)
	if err != nil {
		return nil, err
	}

	token, _ := readToken(d)

	return &anchorctl.Ctl{
		Bin:    tools.Anchorctl,
		Socket: d.Socket(),
		Token:  token,
		SetID:  tools.SetID,
	}, nil
}

// readToken is the daemon's bearer token; "" with the error when it cannot be read.
func readToken(d paths.Dirs) (string, error) {
	b, err := os.ReadFile(d.TokenFile())

	return strings.TrimSpace(string(b)), err
}

// runQuiet runs anchorctl and returns its output, for the places conflux embeds it
// in its own (conflux status, mainly).
func runQuiet(ctx context.Context, bin string, env, args []string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env

	out, err := cmd.CombinedOutput()

	return string(out), err
}

// ephemeralEnv set to 1 sends pass-through to the ephemeral anchor while the installed one
// runs too; see activeDirs.
const ephemeralEnv = "CONFLUX_EPHEMERAL"

// activeDirs is the root whose anchor the pass-through reaches: the machine's own, or an
// ephemeral run's. The ephemeral one only when it is the one running, or when asked for by
// CONFLUX_EPHEMERAL=1: a command never switches anchors because one was started beside it.
func activeDirs() paths.Dirs {
	installed := paths.Default()

	eph, live := liveEphemeral()
	if !live {
		return installed
	}

	if os.Getenv(ephemeralEnv) == "1" {
		return eph
	}

	if _, err := os.Stat(installed.Socket()); err == nil {
		return installed
	}

	return eph
}

// liveEphemeral is the root of the ephemeral run that is running, if one is: the one whose
// lock is held.
func liveEphemeral() (paths.Dirs, bool) {
	d, run := ephemeralAt(paths.EphemeralRoot())

	return d, run == liveRun
}

// runState is what an ephemeral root says of its run, by its lock.
type runState int

const (
	noRun    runState = iota // no lock: no run, or none since the root was emptied
	liveRun                  // the lock, held: a run is running
	staleRun                 // the lock, held by nobody: a run that was killed left it
)

// ephemeralAt is the ephemeral root at root and what it says of its run, asking its lock once.
func ephemeralAt(root string) (paths.Dirs, runState) {
	d := paths.Dirs{Root: root}

	if _, err := os.Stat(d.ServeLockFile()); err != nil {
		return d, noRun
	}

	switch held, err := flock.Held(d.ServeLockFile()); {
	case err != nil:
		return d, noRun
	case held:
		return d, liveRun
	default:
		return d, staleRun
	}
}

// errEphemeralStarting is an ephemeral run asked for before it is up.
var errEphemeralStarting = errors.New("the ephemeral run is still starting; ask again once it is up")

// toolsFor is the anchor pair to reach d's daemon with. An ephemeral run's root is the run's
// own: a reader runs its own anchorctl from memory where the platform allows it, as the run
// does, and otherwise takes the pair it finds there, writing nothing; and asks nothing until
// the run has marked itself up, since before that the run may still be clearing what a killed
// one left -- and a reader that refilled what it was clearing, or held one of its binaries
// open, would stop it.
func toolsFor(d paths.Dirs) (*libexec.Tools, error) {
	if d.Root != paths.EphemeralRoot() {
		return libexec.Ensure(d)
	}

	if !daemon.IsLiveReady(d) {
		return nil, errEphemeralStarting
	}

	if t, err := libexec.AnchorctlInMemory(); err == nil {
		return t, nil
	}

	return libexec.Extracted(d)
}
