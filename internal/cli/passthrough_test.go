package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/anchortest"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// TestAPassThroughWithNothingRunningMakesNothing: on a machine with no daemon -- one never
// installed, or uninstalled -- a pass-through says so and leaves the disk as it found it,
// rather than extracting the anchor pair into directories uninstall removed.
func TestAPassThroughWithNothingRunningMakesNothing(t *testing.T) {
	root := filepath.Join(t.TempDir(), "conflux")
	t.Cleanup(paths.UseRoot(root))
	t.Setenv("ANCHOR_SOCKET", "")

	_, errOut, code := capture(t, "peers")

	if code != ExitUnavailable || !strings.Contains(errOut, "nothing is running here") {
		t.Errorf("conflux peers with nothing running exited %d:\n%s", code, errOut)
	}

	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Errorf("the pass-through made %s (%v); nothing should be on disk", root, err)
	}
}

// ranAnchorctl is the anchorctl a pass-through would have run, "" for none, and whether in
// place of conflux (anchorctlExec) rather than as its child (anchorctlRun).
type ranAnchorctl struct {
	bin     string
	inPlace bool
}

// stubAnchorctl replaces the pass-through's anchorctl for the test, and returns what it would
// have run.
func stubAnchorctl(t *testing.T) *ranAnchorctl {
	t.Helper()

	var ran ranAnchorctl

	wasExec, wasRun := anchorctlExec, anchorctlRun
	anchorctlExec = func(bin string, _, _ []string) int { ran = ranAnchorctl{bin, true}; return ExitOK }
	anchorctlRun = func(bin string, _, _ []string) int { ran = ranAnchorctl{bin, false}; return ExitOK }

	t.Cleanup(func() { anchorctlExec, anchorctlRun = wasExec, wasRun })

	return &ran
}

// TestAPassThroughToANamedSocketMakesNothing: a daemon the user names, by ANCHOR_SOCKET or
// -socket, is not conflux's, so reaching it makes nothing of conflux's: no root, and no pair
// extracted into one.
func TestAPassThroughToANamedSocketMakesNothing(t *testing.T) {
	anchortest.Require(t)

	root := filepath.Join(t.TempDir(), "conflux")
	t.Cleanup(paths.UseRoot(root))
	t.Setenv("ANCHOR_SOCKET", filepath.Join(t.TempDir(), "theirs.sock"))

	ran := stubAnchorctl(t)

	if _, errOut, code := capture(t, "peers"); code != ExitOK || ran.bin == "" {
		t.Errorf("conflux peers to a named socket exited %d, running %q:\n%s", code, ran.bin, errOut)
	}

	if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a pass-through to a named socket made %s (%v); nothing should be on disk", root, err)
	}
}

// TestAPassThroughToANamedSocketReplacesConflux: a named socket's anchorctl runs in place of
// conflux, as every other pass-through's does, so what conflux is sent -- a SIGTERM, a SIGINT --
// reaches anchorctl: from a whole extraction, or from memory on Linux. Only a temporary copy,
// which conflux removes once anchorctl has finished with it, runs as conflux's child.
func TestAPassThroughToANamedSocketReplacesConflux(t *testing.T) {
	anchortest.Require(t)

	t.Setenv("ANCHOR_SOCKET", filepath.Join(t.TempDir(), "theirs.sock"))

	ran := stubAnchorctl(t)

	// Nothing extracted: from memory on Linux, and elsewhere a temporary copy.
	t.Cleanup(paths.UseRoot(filepath.Join(t.TempDir(), "conflux")))

	if _, errOut, code := capture(t, "peers"); code != ExitOK || ran.inPlace != (runtime.GOOS == "linux") {
		t.Errorf("conflux peers to a named socket, nothing extracted, on %s: exit %d, ran %+v:\n%s",
			runtime.GOOS, code, *ran, errOut)
	}

	tools, err := libexec.Ensure(pathstest.Root(t))
	if err != nil {
		t.Fatal(err)
	}

	*ran = ranAnchorctl{}

	if _, errOut, code := capture(t, "peers"); code != ExitOK || *ran != (ranAnchorctl{tools.Anchorctl, true}) {
		t.Errorf("conflux peers to a named socket, with a whole extraction: exit %d, ran %+v, want %s in place:\n%s",
			code, *ran, tools.Anchorctl, errOut)
	}
}

// TestHelpIsACommandOrAFlag: usage reaches anchorctl with nothing running, and only a
// request for it does -- not the word help as some flag's value.
func TestHelpIsACommandOrAFlag(t *testing.T) {
	anchortest.Require(t)

	for args, want := range map[string]bool{
		"-h":      true,
		"--help":  true,
		"--h":     true,
		"-h=true": true,
		"help":    false,
		"peers":   false,
		"-target": false,
		"X":       false,
		"-reason": false,
	} {
		if got := helpFlag(args); got != want {
			t.Errorf("helpFlag(%q) = %v, want %v", args, got, want)
		}
	}

	root := filepath.Join(t.TempDir(), "conflux")
	t.Cleanup(paths.UseRoot(root))
	t.Setenv("ANCHOR_SOCKET", "")
	captureUI(t)
	ran := stubAnchorctl(t)

	for _, tc := range []struct {
		args    []string
		wantOK  bool
		wantRun bool
	}{
		{args: []string{"help"}, wantOK: true, wantRun: true},
		{args: []string{"help", "block"}, wantOK: true, wantRun: true},
		{args: []string{"block", "-h"}, wantOK: true, wantRun: true},
		{args: []string{"peers", "--help"}, wantOK: true, wantRun: true},
		{args: []string{"peers", "--h"}, wantOK: true, wantRun: true},
		{args: []string{"block", "-h=true"}, wantOK: true, wantRun: true},
		{args: []string{"block", "-target", "X", "-reason", "help"}, wantOK: false, wantRun: false},
		{args: []string{"peers"}, wantOK: false, wantRun: false},
	} {
		*ran = ranAnchorctl{}
		code := passthrough(tc.args)
		if (code == ExitOK) != tc.wantOK || (ran.bin != "") != tc.wantRun {
			t.Errorf("passthrough(%q): code=%d ran=%+v, wantOK=%v wantRun=%v", tc.args, code, *ran, tc.wantOK, tc.wantRun)
		}
	}
}

// TestRenewWithNoCredentialIsUnavailable: a machine configured but never enrolled, or
// enrolled and never started, has nothing to renew -- unavailable, as documented, not a
// failure.
func TestRenewWithNoCredentialIsUnavailable(t *testing.T) {
	d := pathstest.Root(t)

	if err := config.Save(d, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}}); err != nil {
		t.Fatal(err)
	}

	if code := renewNow(t.Context(), d); code != ExitUnavailable {
		t.Errorf("renew with no manifest exited %d, want %d", code, ExitUnavailable)
	}
}

// TestAPassThroughToAStartingEphemeralRunSaysStarting: while an ephemeral run holds its lock
// before marking itself ready (even before anchord creates its socket), a pass-through says the
// ephemeral run is still starting rather than reporting "nothing is running here".
func TestAPassThroughToAStartingEphemeralRunSaysStarting(t *testing.T) {
	t.Cleanup(paths.UseRoot(t.TempDir()))
	t.Setenv("ANCHOR_SOCKET", "")

	d := paths.Ephemeral()
	if err := d.EnsureAll(); err != nil {
		t.Fatal(err)
	}

	unlock, ok, err := flock.TryAcquire(d.ServeLockFile())
	if err != nil || !ok {
		t.Fatalf("hold the ephemeral lock: %v", err)
	}
	t.Cleanup(unlock)

	_, errOut, code := capture(t, "peers")
	if code != ExitError || !strings.Contains(errOut, errEphemeralStarting.Error()) {
		t.Errorf("conflux peers during ephemeral startup exited %d:\n%s\nwant exit %d with %q",
			code, errOut, ExitError, errEphemeralStarting.Error())
	}
}

// TestHelpReturnsVerbsExitCode: `conflux help VERB` must propagate the verb's exit code
// rather than unconditionally returning ExitOK.
func TestHelpReturnsVerbsExitCode(t *testing.T) {
	anchortest.Require(t)

	wasExec, wasRun := anchorctlExec, anchorctlRun
	anchorctlExec = func(_ string, _, _ []string) int { return ExitChildFailed }
	anchorctlRun = func(_ string, _, _ []string) int { return ExitChildFailed }
	t.Cleanup(func() { anchorctlExec, anchorctlRun = wasExec, wasRun })

	if _, errOut, code := capture(t, "help", "anchorctl"); code != ExitChildFailed {
		t.Errorf("conflux help anchorctl exited %d, want %d:\n%s", code, ExitChildFailed, errOut)
	}
}

// TestDataPassesThroughUnchanged proves `conflux data` (and its flags) forwards verbatim to
// anchorctl without being shadowed by a conflux verb.
func TestDataPassesThroughUnchanged(t *testing.T) {
	anchortest.Require(t)

	t.Setenv("ANCHOR_SOCKET", filepath.Join(t.TempDir(), "theirs.sock"))
	t.Cleanup(paths.UseRoot(filepath.Join(t.TempDir(), "conflux")))

	var gotArgs []string
	wasExec, wasRun := anchorctlExec, anchorctlRun
	anchorctlExec = func(_ string, args, _ []string) int { gotArgs = args; return ExitOK }
	anchorctlRun = func(_ string, args, _ []string) int { gotArgs = args; return ExitOK }
	t.Cleanup(func() { anchorctlExec, anchorctlRun = wasExec, wasRun })

	// Managed pass-through uses Ctl.PassthroughEnv(), while this test sets ANCHOR_SOCKET
	// and hits anchorctlAside (os.Environ()); both preserve operator env such as
	// ANCHOR_S3_SECRET_KEY. Ctl.Env() stripping is tested in internal/anchorctl/ctl_test.go.
	t.Setenv("ANCHOR_S3_SECRET_KEY", "ambient-secret-must-not-leak")

	for _, want := range [][]string{
		{"data", "-put", "-bucket", "logs", "-key", "a/b"},
		{"data", "-put", "-bucket", "b", "-key", "k", "-file", "/path/big"},
		{"data", "-get", "-bucket", "b", "-key", "k", "-out", "/path/out"},
		{"data", "-delete-bucket", "b"},
		{"data", "-rotate-s3-keys"},
		{"forward", "-add", "127.0.0.1:8080=[fd00::1]:80"},
	} {
		gotArgs = nil

		out, errOut, code := capture(t, want...)
		if code != ExitOK {
			t.Fatalf("conflux %v exited %d:\n%s", want, code, errOut)
		}

		if out != "" || errOut != "" {
			t.Errorf("conflux %v buffered or printed unexpected output: stdout=%q stderr=%q", want, out, errOut)
		}

		if strings.Join(gotArgs, " ") != strings.Join(want, " ") {
			t.Errorf("forwarded args = %v, want %v", gotArgs, want)
		}

		if strings.Contains(strings.Join(gotArgs, " "), "ambient-secret-must-not-leak") ||
			strings.Contains(out, "ambient-secret-must-not-leak") ||
			strings.Contains(errOut, "ambient-secret-must-not-leak") {
			t.Errorf("conflux %v leaked ambient secret", want)
		}
	}
}

// TestHelpListsForwardPassThrough ensures `conflux help` lists the `forward` pass-through command.
func TestHelpListsForwardPassThrough(t *testing.T) {
	t.Cleanup(paths.UseRoot(t.TempDir()))

	out, _, code := capture(t, "help")
	if code != ExitOK {
		t.Fatalf("help exited %d", code)
	}

	if !strings.Contains(out, "\n  forward ") {
		t.Errorf("conflux help does not list forward:\n%s", out)
	}
}

func envValue(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, prefix); ok {
			return v, true
		}
	}
	return "", false
}

// TestHelpFlagValuesPassThroughToLiveDaemon ensures help-like flag values reach a live
// daemon with ANCHOR_SOCKET and ANCHORD_TOKEN, while nothing-running usage and user-named
// -socket invocations still go through anchorctlAside without leaking ANCHORD_TOKEN.
func TestHelpFlagValuesPassThroughToLiveDaemon(t *testing.T) {
	anchortest.Require(t)

	// 1. Live daemon socket + readable token: help-like flag values pass through to anchorctlExec
	// with ANCHOR_SOCKET and ANCHORD_TOKEN set.
	t.Run("live daemon receives help-like flag values", func(t *testing.T) {
		d := pathstest.Root(t)
		t.Setenv("ANCHOR_SOCKET", "")
		t.Setenv("ANCHORD_TOKEN", "")

		if err := os.MkdirAll(filepath.Dir(d.Socket()), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.Socket(), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.TokenFile(), []byte("live-secret-token\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		tools, err := libexec.Ensure(d)
		if err != nil {
			t.Fatal(err)
		}

		var gotBin string
		var gotEnv []string
		var gotArgs []string
		var inPlace bool

		wasExec, wasRun := anchorctlExec, anchorctlRun
		anchorctlExec = func(bin string, args, env []string) int {
			gotBin, gotArgs, gotEnv, inPlace = bin, args, env, true
			return ExitOK
		}
		anchorctlRun = func(bin string, args, env []string) int {
			gotBin, gotArgs, gotEnv, inPlace = bin, args, env, false
			return ExitOK
		}
		t.Cleanup(func() { anchorctlExec, anchorctlRun = wasExec, wasRun })

		for _, args := range [][]string{
			{"block", "-target", "X", "-reason", "-h"},
			{"send", "-to", "X", "-protocol", "chat", "-data", "--help"},
		} {
			gotBin, gotEnv, gotArgs, inPlace = "", nil, nil, false
			out, errOut, code := capture(t, args...)
			if code != ExitOK || out != "" || errOut != "" {
				t.Fatalf("conflux %v: code=%d stdout=%q stderr=%q", args, code, out, errOut)
			}
			if !inPlace || gotBin != tools.Anchorctl {
				t.Errorf("conflux %v: gotBin=%q inPlace=%v, want %q inPlace=true", args, gotBin, inPlace, tools.Anchorctl)
			}
			if strings.Join(gotArgs, " ") != strings.Join(args, " ") {
				t.Errorf("conflux %v: gotArgs=%v", args, gotArgs)
			}
			if sock, ok := envValue(gotEnv, "ANCHOR_SOCKET"); !ok || sock != d.Socket() {
				t.Errorf("conflux %v: ANCHOR_SOCKET=%q (ok=%v), want %q", args, sock, ok, d.Socket())
			}
			if tok, ok := envValue(gotEnv, "ANCHORD_TOKEN"); !ok || tok != "live-secret-token" {
				t.Errorf("conflux %v: ANCHORD_TOKEN=%q (ok=%v), want live-secret-token", args, tok, ok)
			}
		}

		// User-supplied -socket (or -socket as a value) must still go through anchorctlAside
		// and never leak ANCHORD_TOKEN even when a live daemon exists.
		for _, args := range [][]string{
			{"block", "-target", "X", "-reason", "-socket"},
			{"block", "-socket", "/other", "-h"},
		} {
			gotEnv = nil
			out, errOut, code := capture(t, args...)
			if code != ExitOK || out != "" || errOut != "" {
				t.Fatalf("conflux %v: code=%d stdout=%q stderr=%q", args, code, out, errOut)
			}
			if tok, ok := envValue(gotEnv, "ANCHORD_TOKEN"); ok && tok == "live-secret-token" {
				t.Errorf("conflux %v leaked live ANCHORD_TOKEN via anchorctlAside", args)
			}
			if sock, ok := envValue(gotEnv, "ANCHOR_SOCKET"); ok && sock == d.Socket() {
				t.Errorf("conflux %v injected live ANCHOR_SOCKET via anchorctlAside", args)
			}
		}
	})

	// 2. Live daemon socket + readable token with Libexec absent: -h probe and `help <cmd>`
	// must NEVER extract into d.Libexec(), `help <cmd>` must not leak ANCHORD_TOKEN, and
	// help-like flag values still forward ANCHOR_SOCKET/ANCHORD_TOKEN via anchorctlAside.
	t.Run("help probe and help command with libexec absent never extract", func(t *testing.T) {
		d := pathstest.Root(t)
		t.Setenv("ANCHOR_SOCKET", "")
		t.Setenv("ANCHORD_TOKEN", "")

		if err := os.MkdirAll(filepath.Dir(d.Socket()), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.Socket(), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.TokenFile(), []byte("live-secret-token\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var gotEnv []string
		var gotArgs []string
		var ranBin string
		wasExec, wasRun := anchorctlExec, anchorctlRun
		anchorctlExec = func(bin string, args, env []string) int {
			ranBin, gotArgs, gotEnv = bin, args, env
			return ExitOK
		}
		anchorctlRun = func(bin string, args, env []string) int {
			ranBin, gotArgs, gotEnv = bin, args, env
			return ExitOK
		}
		t.Cleanup(func() { anchorctlExec, anchorctlRun = wasExec, wasRun })

		for _, tc := range []struct {
			name      string
			args      []string
			wantToken bool
			wantArgs  []string
		}{
			{name: "block -h", args: []string{"block", "-h"}, wantToken: true, wantArgs: []string{"block", "-h"}},
			{name: "help block", args: []string{"help", "block"}, wantToken: false, wantArgs: []string{"block", "-h"}},
			{name: "help anchorctl", args: []string{"help", "anchorctl"}, wantToken: false, wantArgs: []string{"-h"}},
			{name: "anchorctl -h", args: []string{"anchorctl", "-h"}, wantToken: false, wantArgs: []string{"-h"}},
			{name: "reason -h", args: []string{"block", "-target", "X", "-reason", "-h"}, wantToken: true, wantArgs: []string{"block", "-target", "X", "-reason", "-h"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gotEnv, gotArgs, ranBin = nil, nil, ""
				out, errOut, code := capture(t, tc.args...)
				if code != ExitOK || ranBin == "" || out != "" || errOut != "" {
					t.Fatalf("conflux %v: code=%d ranBin=%q stdout=%q stderr=%q", tc.args, code, ranBin, out, errOut)
				}
				if !slices.Equal(gotArgs, tc.wantArgs) {
					t.Errorf("conflux %v: gotArgs=%v, want %v", tc.args, gotArgs, tc.wantArgs)
				}
				if _, err := os.Stat(d.Libexec()); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("conflux %v created %s (%v); must not extract", tc.args, d.Libexec(), err)
				}
				tok, hasTok := envValue(gotEnv, "ANCHORD_TOKEN")
				sock, hasSock := envValue(gotEnv, "ANCHOR_SOCKET")
				if tc.wantToken {
					if !hasTok || tok != "live-secret-token" {
						t.Errorf("conflux %v: ANCHORD_TOKEN=%q (ok=%v), want live-secret-token", tc.args, tok, hasTok)
					}
					if !hasSock || sock != d.Socket() {
						t.Errorf("conflux %v: ANCHOR_SOCKET=%q (ok=%v), want %q", tc.args, sock, hasSock, d.Socket())
					}
				} else {
					if hasTok && tok == "live-secret-token" {
						t.Errorf("conflux %v leaked live ANCHORD_TOKEN", tc.args)
					}
					if hasSock && sock == d.Socket() {
						t.Errorf("conflux %v injected live ANCHOR_SOCKET", tc.args)
					}
				}
			})
		}
	})

	// 3. Nothing running: `block -h` and `help block` fall back to anchorctlAside and create no files.
	t.Run("nothing running falls back to anchorctlAside", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "conflux")
		t.Cleanup(paths.UseRoot(root))
		t.Setenv("ANCHOR_SOCKET", "")
		t.Setenv("ANCHORD_TOKEN", "")

		ran := stubAnchorctl(t)
		for _, args := range [][]string{
			{"block", "-h"},
			{"help", "block"},
		} {
			*ran = ranAnchorctl{}
			_, errOut, code := capture(t, args...)
			if code != ExitOK || ran.bin == "" {
				t.Errorf("conflux %v with nothing running: code=%d ran=%+v stderr=%s", args, code, *ran, errOut)
			}
			if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("conflux %v created %s (%v); nothing should be on disk", args, root, err)
			}
		}
	})
}
