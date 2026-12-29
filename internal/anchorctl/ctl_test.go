package anchorctl

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
)

// TestAnErrorSaysWhyNothingRan: an anchorctl that never started writes nothing to
// stderr, and an exit code of -1 is not a reason. The error has to carry the run's own
// -- a failed exec on Unix, a failed lookup on Windows -- and not read as an exit.
func TestAnErrorSaysWhyNothingRan(t *testing.T) {
	c := &Ctl{Bin: filepath.Join(t.TempDir(), "anchorctl")}

	_, err := c.Status(t.Context())
	if err == nil {
		t.Fatal("Status succeeded with no binary to run")
	}

	var e *Error
	if !errors.As(err, &e) || e.Err == nil {
		t.Fatalf("the error carries no reason: %v", err)
	}

	if exit := new(exec.ExitError); errors.As(err, &exit) || strings.Contains(err.Error(), "exit status") {
		t.Errorf("a binary that never started reads as an exit: %v", err)
	}
}

// TestConfluxsOwnCallsReachConfluxsDaemon: a shell that exports anchor's ANCHOR_SOCKET and
// ANCHORD_TOKEN, as anchor's operations guide says to, keeps them for what is typed through
// to anchorctl, and never for a call conflux makes for itself: a start that pipes an ephemeral
// run's credential to the daemon the shell names would leave it there when the run ends.
func TestConfluxsOwnCallsReachConfluxsDaemon(t *testing.T) {
	t.Setenv(SocketEnv, "/run/other/anchord.sock")
	t.Setenv(TokenEnv, "theirs")

	c := &Ctl{Socket: "/run/conflux/anchord.sock", Token: "ours"}

	values := func(env []string, name string) []string {
		var got []string

		for _, kv := range env {
			if k, v, _ := strings.Cut(kv, "="); k == name {
				got = append(got, v)
			}
		}

		return got
	}

	own := c.Env()
	if got := values(own, SocketEnv); !slices.Equal(got, []string{c.Socket}) {
		t.Errorf("conflux's own call: %s = %q, want only %q", SocketEnv, got, c.Socket)
	}

	if got := values(own, TokenEnv); !slices.Equal(got, []string{c.Token}) {
		t.Errorf("conflux's own call: %s = %q, want only %q", TokenEnv, got, c.Token)
	}

	typed := c.PassthroughEnv()
	if got := values(typed, SocketEnv); !slices.Equal(got, []string{"/run/other/anchord.sock"}) {
		t.Errorf("pass-through: %s = %q, want the caller's", SocketEnv, got)
	}

	if got := values(typed, TokenEnv); !slices.Equal(got, []string{"theirs"}) {
		t.Errorf("pass-through: %s = %q, want the caller's", TokenEnv, got)
	}

	t.Setenv(SocketEnv, "")
	t.Setenv(TokenEnv, "")

	emptyEnv := c.PassthroughEnv()
	if got := values(emptyEnv, SocketEnv); !slices.Equal(got, []string{c.Socket}) {
		t.Errorf("pass-through with empty %s: got %q, want only %q", SocketEnv, got, c.Socket)
	}

	if got := values(emptyEnv, TokenEnv); !slices.Equal(got, []string{c.Token}) {
		t.Errorf("pass-through with empty %s: got %q, want only %q", TokenEnv, got, c.Token)
	}

	os.Unsetenv(SocketEnv)
	os.Unsetenv(TokenEnv)

	unsetEnv := c.PassthroughEnv()
	if got := values(unsetEnv, SocketEnv); !slices.Equal(got, []string{c.Socket}) {
		t.Errorf("pass-through with nothing set: %s = %q, want conflux's", SocketEnv, got)
	}

	if got := values(unsetEnv, TokenEnv); !slices.Equal(got, []string{c.Token}) {
		t.Errorf("pass-through with nothing set: %s = %q, want conflux's", TokenEnv, got)
	}
}

// TestACredentialRefusalIsToldFromOtherFailures: anchor's refusal of a credential -- one that
// does not verify, for another AnchorID among them; one for another place in the realm tree; one
// granting other taints; one missing protect or datanode capability; one from another tree than
// the pinned genesis; none at all -- is told, in the words anchord answers with and anchorctl
// relays, from a run that failed for any other reason, which says nothing about the credential.
func TestACredentialRefusalIsToldFromOtherFailures(t *testing.T) {
	refused := map[string]string{
		"another AnchorID": "anchorctl: cred: anchor: the realm credential was refused: " +
			"realm: credential names a different anchor",
		"another place in the tree": "anchorctl: anchor: the replacement credential names a different realm path; " +
			"re-delegating an anchor is a restart, not a renewal\n  issue credential for the current realm (anchor or observer), or restart in the new realm",
		"other taints": "anchorctl: anchor: the realm credential does not grant this anchor's taints; " +
			"moving an anchor's compartments is a restart, not a renewal",
		"no protect capability":  "anchorctl: anchor: this anchor's realm credential does not grant protect",
		"no datanode capability": "anchorctl: anchor: this anchor's realm credential does not grant datanode",
		"another tree":           "anchorctl: start: anchor: realm root is not the pinned genesis: have x, want y",
		"none at all":            "anchorctl: cred: anchor: this realm requires a realm credential",
	}

	for name, stderr := range refused {
		err := &Error{Args: RenewArgs(), Stderr: stderr, Err: errors.New("exit status 1")}

		if !CredRefused(err) || !CredRefusal(err.Error()) {
			t.Errorf("%s: %q is not told as a refusal of the credential", name, stderr)
		}
	}

	for name, err := range map[string]error{
		"nothing running": &Error{Args: RenewArgs(), Stderr: "anchorctl: no anchor is running"},
		"no daemon": &Error{Args: RenewArgs(), Stderr: "anchorctl: connection error: dial unix /run/conflux/anchord.sock\n" +
			"  is anchord running on that socket, and can it reach the peer?"},
		"no anchorctl":  &Error{Args: RenewArgs(), Err: exec.ErrNotFound},
		"not anchorctl": errors.New("anchor: the realm credential was refused"),
		"none":          nil,
	} {
		if CredRefused(err) {
			t.Errorf("%s: %v is told as a refusal of the credential", name, err)
		}
	}

	if CredRefusal("anchord will not start with this configuration: the TUN device is busy") {
		t.Error("a start refused for the host is told as a refusal of the credential")
	}

	// A credential not valid yet by the host's clock is refused as any that does not verify, and
	// told apart, since the clock may be what is wrong.
	notYet := &Error{Args: RenewArgs(), Stderr: "anchorctl: config: anchor: the realm credential was refused: " +
		"realm: credential is not valid yet"}
	if !CredRefused(notYet) || !NotYetValid(notYet) {
		t.Errorf("%v is not told as a credential not valid yet", notYet)
	}

	for _, stderr := range refused {
		if err := (&Error{Args: RenewArgs(), Stderr: stderr}); NotYetValid(err) {
			t.Errorf("%v is told as a credential not valid yet", err)
		}
	}
}

func TestWatchEvents(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	c := &Ctl{Bin: bin, Socket: "/tmp/unused.sock", Token: "tok"}

	t.Run("emit-and-exit", func(t *testing.T) {
		t.Setenv("CONFLUX_TEST_FAKE_EVENTS", "emit-and-exit")

		var got []string
		var details []string
		if err := c.WatchEvents(t.Context(), func(kind, detail string) {
			got = append(got, kind)
			details = append(details, detail)
		}); err != nil {
			t.Fatalf("WatchEvents: %v", err)
		}

		want := []string{"peer-connected", EventKindCredRenewalDue}
		if !slices.Equal(got, want) {
			t.Fatalf("events = %v, want %v", got, want)
		}

		wantDetails := []string{"abcd123456", "expires soon"}
		if !slices.Equal(details, wantDetails) {
			t.Errorf("details = %v, want %v", details, wantDetails)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		t.Setenv("CONFLUX_TEST_FAKE_EVENTS", "emit-and-block")

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var got []string
		err := c.WatchEvents(ctx, func(kind, _ string) {
			got = append(got, kind)
			if kind == EventKindCredRenewalDue {
				cancel()
			}
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("WatchEvents err = %v, want context.Canceled", err)
		}

		if !slices.Equal(got, []string{EventKindCredRenewalDue}) {
			t.Errorf("events = %v, want [%s]", got, EventKindCredRenewalDue)
		}
	})
}

func TestErrorRedactsSecrets(t *testing.T) {
	const secret = "super-secret-key-987654"
	for name, args := range map[string][]string{
		"single-dash separate": {"data", "-start", "-s3-secret-key", secret, "-dir", "/tmp/d"},
		"double-dash separate": {"data", "-start", "--s3-secret-key", secret, "-dir", "/tmp/d"},
		"single-dash equals":   {"data", "-start", "-s3-secret-key=" + secret, "-dir", "/tmp/d"},
		"double-dash equals":   {"data", "-start", "--s3-secret-key=" + secret, "-dir", "/tmp/d"},
	} {
		t.Run(name, func(t *testing.T) {
			e := &Error{
				Args:   args,
				Stderr: "failed\n  AWS_SECRET_ACCESS_KEY=" + secret + "\n",
				Err:    errors.New("exit status 1"),
			}
			msg := e.Error()
			if strings.Contains(msg, secret) {
				t.Errorf("secret leaked in Error.Error(): %s", msg)
			}
			if !strings.Contains(msg, "<redacted>") {
				t.Errorf("expected <redacted> in Error.Error(): %s", msg)
			}
		})
	}
}

func TestDataWrappers(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFLUX_TEST_FAKE_DATA", "1")
	c := &Ctl{Bin: bin, Socket: "/tmp/unused.sock", Token: "tok"}

	st, err := c.DataStart(t.Context(), "/tmp/data", nil)
	if err != nil {
		t.Fatalf("DataStart: %v", err)
	}
	if !st.Running || !st.AnchorAttached || st.Shards != 3 {
		t.Fatalf("unexpected DataStart status: %+v", st)
	}

	got, err := c.DataStatus(t.Context())
	if err != nil || !got.Running || got.Objects != 2 {
		t.Fatalf("DataStatus = %+v, %v", got, err)
	}

	if err := c.DataStop(t.Context()); err != nil {
		t.Fatalf("DataStop(not running) should return nil, got: %v", err)
	}

	t.Run("long-line-does-not-deadlock", func(t *testing.T) {
		t.Setenv("CONFLUX_TEST_FAKE_EVENTS", "long-line-and-block")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		err := c.WatchEvents(ctx, nil)
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WatchEvents on >256 KiB line = %v, want prompt scanner error", err)
		}
	})

	t.Run("datastart-scrubs-stderr-secret", func(t *testing.T) {
		const secret = "very-secret-stderr-key-12345"
		t.Setenv("CONFLUX_TEST_FAKE_DATA", "fail-secret")
		_, err := c.DataStart(t.Context(), "/tmp/data", &config.DataNode{
			Enabled:           true,
			S3Listen:          "127.0.0.1:9000",
			S3AccessKeyID:     "AKIA1234",
			S3SecretAccessKey: secret,
		})
		if err == nil {
			t.Fatal("DataStart succeeded, want error")
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("secret leaked in DataStart error: %s", err.Error())
		}
	})

	t.Run("datastart-passes-secret-via-env-not-argv", func(t *testing.T) {
		const secret = "env-secret-key-67890"
		args := DataStartArgs("/tmp/data", &config.DataNode{
			Enabled:           true,
			S3Listen:          "127.0.0.1:9000",
			S3AccessKeyID:     "AKIA1234",
			S3SecretAccessKey: secret,
		})
		if slices.Contains(args, "-s3-secret-key") || slices.Contains(args, secret) {
			t.Fatalf("DataStartArgs leaked secret flag or value on argv: %q", args)
		}
		if !slices.Contains(args, "-s3-access-key") || !slices.Contains(args, "AKIA1234") {
			t.Fatalf("DataStartArgs dropped -s3-access-key: %q", args)
		}

		// Ambient ANCHOR_S3_SECRET_KEY (any case) must be stripped from Ctl.Env() and from DataStart when unset.
		const s3SecretEnv = "ANCHOR_S3_SECRET_KEY"
		t.Setenv(s3SecretEnv, "ambient-leak")
		t.Setenv("anchor_s3_secret_key", "ambient-leak-lower")
		for _, kv := range c.Env() {
			if k, _, _ := strings.Cut(kv, "="); strings.EqualFold(k, s3SecretEnv) {
				t.Fatalf("Ctl.Env() kept ambient %s: %q", s3SecretEnv, kv)
			}
		}

		t.Setenv("CONFLUX_TEST_FAKE_DATA", "check-env")
		t.Setenv("CONFLUX_TEST_EXPECT_S3_SECRET", "")
		if _, err := c.DataStart(t.Context(), "/tmp/data", nil); err != nil {
			t.Fatalf("DataStart(nil) with ambient %s: %v", s3SecretEnv, err)
		}

		t.Setenv("CONFLUX_TEST_EXPECT_S3_SECRET", secret)
		if _, err := c.DataStart(t.Context(), "/tmp/data", &config.DataNode{
			Enabled:           true,
			S3Listen:          "127.0.0.1:9000",
			S3AccessKeyID:     "AKIA1234",
			S3SecretAccessKey: secret,
		}); err != nil {
			t.Fatalf("DataStart with secret: %v", err)
		}
	})

	t.Run("rotate-s3-keys-ok", func(t *testing.T) {
		t.Setenv("ANCHOR_S3_SECRET_KEY", "ambient-secret-must-be-stripped")
		t.Setenv("CONFLUX_TEST_FAKE_ROTATE", "ok")
		got, err := c.RotateS3Keys(t.Context())
		if err != nil {
			t.Fatalf("RotateS3Keys(ok): %v", err)
		}
		if got.AccessKeyID != "VNROT01" || got.SecretAccessKey != "rotated-secret-value-99999" || got.Region != "ap-southeast-2" || !slices.Equal(got.Endpoints, []string{"http://127.0.0.1:9000"}) {
			t.Fatalf("RotateS3Keys(ok) = %+v", got)
		}
	})

	t.Run("rotate-s3-keys-fail-redacts-stderr", func(t *testing.T) {
		t.Setenv("CONFLUX_TEST_FAKE_ROTATE", "fail-secret")
		_, err := c.RotateS3Keys(t.Context())
		if err == nil {
			t.Fatal("RotateS3Keys(fail-secret) succeeded, want error")
		}
		if strings.Contains(err.Error(), "rotated-stderr-secret-88888") {
			t.Errorf("secret leaked in RotateS3Keys error: %s", err.Error())
		}
		if !strings.Contains(err.Error(), "<redacted>") {
			t.Errorf("expected <redacted> in RotateS3Keys error: %s", err.Error())
		}
	})

	t.Run("rotate-s3-keys-incomplete-no-leak", func(t *testing.T) {
		t.Setenv("CONFLUX_TEST_FAKE_ROTATE", "incomplete")
		_, err := c.RotateS3Keys(t.Context())
		if err == nil {
			t.Fatal("RotateS3Keys(incomplete) succeeded, want error")
		}
		if strings.Contains(err.Error(), "incomplete-secret-77777") {
			t.Errorf("secret leaked in RotateS3Keys incomplete error: %s", err.Error())
		}
	})
}

func TestCtlPeers(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := &Ctl{Bin: bin, Socket: "/tmp/unused.sock", Token: "tok"}

	t.Setenv("CONFLUX_TEST_FAKE_PEERS", "ok")
	peers, err := c.Peers(t.Context())
	if err != nil || len(peers) != 1 || peers[0].ID != "anchordata1" || !peers[0].Connected || !peers[0].OffersRelay || peers[0].OverlayIPv4 != "10.8.0.2" || peers[0].Reachability != "nat-cone" || peers[0].RTT != "14ms" {
		t.Fatalf("Peers(ok) = %+v, %v", peers, err)
	}

	t.Setenv("CONFLUX_TEST_FAKE_PEERS", "not-running")
	peers, err = c.Peers(t.Context())
	if err != nil || len(peers) != 0 {
		t.Fatalf("Peers(not-running) = %+v, %v; want nil, nil", peers, err)
	}

	t.Setenv("CONFLUX_TEST_FAKE_PEERS", "fail")
	if _, err := c.Peers(t.Context()); err == nil {
		t.Fatal("Peers(fail) succeeded, want error")
	}
}

func TestRedactSecretLines(t *testing.T) {
	const secret = "ultra-secret-value-xyz"
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"  AWS_SECRET_ACCESS_KEY=" + secret, "  AWS_SECRET_ACCESS_KEY=<redacted>"},
		{"aws_secret_access_key = " + secret, "aws_secret_access_key = <redacted>"},
		{"aws_secret_access_key=" + secret, "aws_secret_access_key=<redacted>"},
		{"AWS_ACCESS_KEY_ID=VN1234", "AWS_ACCESS_KEY_ID=VN1234"},
		{"İ AWS_SECRET_ACCESS_KEY=" + secret, "İ AWS_SECRET_ACCESS_KEY=<redacted>"},
		{"İAWS_SECRET_ACCESS_KEY=" + secret, "İAWS_SECRET_ACCESS_KEY=<redacted>"},
		{"Ⱥ AWS_SECRET_ACCESS_KEY=" + secret, "Ⱥ AWS_SECRET_ACCESS_KEY=<redacted>"},
		{"K AWS_SECRET_ACCESS_KEY=" + secret, "K AWS_SECRET_ACCESS_KEY=<redacted>"},
		{"\xff AWS_SECRET_ACCESS_KEY=" + secret, "\xff AWS_SECRET_ACCESS_KEY=<redacted>"},
		{strings.Repeat("Ⱥ", 22) + "AWS_SECRET_ACCESS_KEY=s", strings.Repeat("Ⱥ", 22) + "AWS_SECRET_ACCESS_KEY=<redacted>"},
		{strings.Repeat("İ", 30) + "AWS_SECRET_ACCESS_KEY=s", strings.Repeat("İ", 30) + "AWS_SECRET_ACCESS_KEY=<redacted>"},
		{strings.Repeat("\xff", 11) + "AWS_SECRET_ACCESS_KEY=s", strings.Repeat("\xff", 11) + "AWS_SECRET_ACCESS_KEY=<redacted>"},
		{"AWS_SECRET_ACCESS_KEY: AWS_SECRET_ACCESS_KEY=" + secret, "AWS_SECRET_ACCESS_KEY: AWS_SECRET_ACCESS_KEY=<redacted>"},
		{"note aws_secret_access_key; aws_secret_access_key = " + secret, "note aws_secret_access_key; aws_secret_access_key = <redacted>"},
	} {
		got := redactSecretLines(tc.in)
		if strings.Contains(got, secret) || got != tc.want {
			t.Errorf("redactSecretLines(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
