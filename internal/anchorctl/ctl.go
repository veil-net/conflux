package anchorctl

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/config"
)

// Environment variables anchorctl reads for its connection details.
//
// Setting these rather than injecting -socket and -token-file is what keeps
// pass-through honest. anchorctl resolves the socket as
// firstNonEmpty(subcommand -socket, global -socket, ANCHOR_SOCKET), so a flag the
// user typed still wins over conflux's environment, and conflux never has to
// rewrite an argv it did not construct.
const (
	SocketEnv   = "ANCHOR_SOCKET"
	TokenEnv    = "ANCHORD_TOKEN"
	S3SecretEnv = "ANCHOR_S3_SECRET_KEY"
)

// Ctl runs the extracted anchorctl against one daemon.
type Ctl struct {
	Bin    string // the extracted anchorctl
	Socket string
	Token  string
	SetID  string
}

// Env is the child environment for conflux's own calls: the caller's, with conflux's socket
// and token in place of any the caller set. anchor's operations guide has operators export
// both, and a call conflux makes for itself -- a start handed the credential, a status, a
// renewal -- must reach conflux's daemon and no other: an ephemeral run's credential piped to
// whatever daemon the shell names would outlive the run.
func (c *Ctl) Env() []string { return c.env(true) }

// PassthroughEnv is the child environment for a command somebody typed: the caller's, with
// conflux's connection details added only where the caller has not set them, so that
// `ANCHOR_SOCKET=... conflux peers` talks to the daemon they named.
func (c *Ctl) PassthroughEnv() []string { return c.env(false) }

func (c *Ctl) env(override bool, extra ...string) []string {
	// Filtered in place: os.Environ returns a copy of its own each call, and every call conflux
	// makes to anchorctl comes through here, so a second slice would be one per call.
	env := os.Environ()
	kept := env[:0]

	var hasSocket, hasToken bool

	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if override && strings.EqualFold(k, S3SecretEnv) {
			continue
		}

		if !connection(k) {
			kept = append(kept, kv)

			continue
		}

		if override || v == "" {
			continue
		}

		kept = append(kept, kv)

		if EnvEqual(k, SocketEnv) {
			hasSocket = true
		} else {
			hasToken = true
		}
	}

	env = kept

	if c.Socket != "" && !hasSocket {
		env = append(env, SocketEnv+"="+c.Socket)
	}

	if c.Token != "" && !hasToken {
		env = append(env, TokenEnv+"="+c.Token)
	}

	return append(env, extra...)
}

// connection reports whether an environment variable is one of the two Env replaces. Windows
// keeps names without regard to case, and so does the comparison there.
func connection(name string) bool {
	return EnvEqual(name, SocketEnv) || EnvEqual(name, TokenEnv)
}

// EnvEqual compares environment variable names, case-insensitively on Windows.
func EnvEqual(a, b string) bool {
	return a == b || (runtime.GOOS == "windows" && strings.EqualFold(a, b))
}

// Error is a failed run, carrying what the child said.
type Error struct {
	Args   []string
	Stderr string

	// Err is how the run failed: an exit status, a signal, or a binary that never
	// started -- which says nothing on stderr and would otherwise read as a bare code.
	Err error
}

func (e *Error) Error() string {
	msg := redactSecretLines(strings.TrimSpace(e.Stderr))
	if msg == "" && e.Err != nil {
		msg = e.Err.Error()
	}

	return fmt.Sprintf("anchorctl %s: %s", strings.Join(redactArgs(e.Args), " "), msg)
}

func redactArgs(args []string) []string {
	out := slices.Clone(args)
	for i := 0; i < len(out); i++ {
		a := out[i]
		if a == "-s3-secret-key" || a == "--s3-secret-key" {
			if i+1 < len(out) {
				out[i+1] = "<redacted>"
				i++
			}
			continue
		}
		for _, prefix := range []string{"-s3-secret-key=", "--s3-secret-key="} {
			if strings.HasPrefix(a, prefix) {
				out[i] = prefix + "<redacted>"
				break
			}
		}
	}

	return out
}

const secretKeyName = "aws_secret_access_key"

// indexFoldASCII returns the byte offset of the first ASCII case-insensitive match of
// lowercase needle in s, or -1 if absent. Operating on raw bytes avoids UTF-8 length changes
// from strings.ToLower and allocates nothing.
func indexFoldASCII(s, needle string) int {
	n := len(needle)
	if n == 0 {
		return 0
	}

	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		matched := true
		for j := range n {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}

	return -1
}

func redactSecretLines(s string) string {
	if indexFoldASCII(s, secretKeyName) < 0 {
		return s
	}

	lines := strings.Split(s, "\n")
	for i, line := range lines {
		offset := 0
		for offset < len(line) {
			rel := indexFoldASCII(line[offset:], secretKeyName)
			if rel < 0 {
				break
			}

			idx := offset + rel
			afterKey := idx + len(secretKeyName)
			rest := line[afterKey:]
			eq := strings.IndexByte(rest, '=')
			if eq >= 0 && strings.TrimSpace(rest[:eq]) == "" {
				afterEq := rest[eq+1:]
				valPrefix := ""
				if len(afterEq) > 0 && (afterEq[0] == ' ' || afterEq[0] == '\t') {
					valPrefix = afterEq[:len(afterEq)-len(strings.TrimLeft(afterEq, " \t"))]
				}

				lines[i] = line[:afterKey+eq+1] + valPrefix + "<redacted>"
				break
			}

			offset = afterKey
		}
	}

	return strings.Join(lines, "\n")
}

func (e *Error) Unwrap() error { return e.Err }

// run invokes anchorctl and returns its stdout.
func (c *Ctl) run(ctx context.Context, stdin []byte, args ...string) (string, error) {
	return c.runWithEnv(ctx, stdin, nil, args...)
}

func (c *Ctl) runWithEnv(ctx context.Context, stdin []byte, extraEnv []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, c.Bin, args...)
	cmd.Env = c.env(true, extraEnv...)

	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}

	var out, errBuf bytes.Buffer

	cmd.Stdout = &out
	cmd.Stderr = &errBuf

	if err := cmd.Run(); err != nil {
		return "", &Error{Args: args, Stderr: errBuf.String(), Err: err}
	}

	return out.String(), nil
}

// Start builds the anchor and starts it.
//
// The manifest goes in on stdin and never onto a second file. anchorctl's
// -manifest takes "-" for stdin and turns everything the document carries into an
// inline secret on the wire, so the identity seed travels from conflux's 0600 file
// through memory and an anonymous pipe to the daemon's socket, and is never written
// anywhere a crash could leave it. It also means no credential is named by path in
// the Start request: what does name a path is -dir, and an uplink's device, which
// anchord's -credentials-dir would confine as well -- a fence conflux does not set,
// since the socket it would guard is conflux's alone.
func (c *Ctl) Start(ctx context.Context, env config.Envelope, mode StartMode) (Started, error) {
	out, err := c.run(ctx, env, mode.Args()...)
	if err != nil {
		return Started{}, err
	}

	s := ParseStarted(out)
	if s.ID == "" {
		return s, fmt.Errorf("anchorctl start said nothing this build recognises:\n%s", strings.TrimSpace(out))
	}

	return s, nil
}

// Metric reads one of the daemon's counters or gauges. One that has not been
// published yet is not an error; it is reported absent.
func (c *Ctl) Metric(ctx context.Context, name string) (float64, bool, error) {
	out, err := c.run(ctx, nil, MetricsArgs()...)
	if err != nil {
		return 0, false, err
	}

	v, ok := ParseMetric(out, name)

	return v, ok, nil
}

// Status asks what is running. A daemon that is up with no anchor in it is not an
// error: it is a daemon between starts, or one whose anchor closed on its own, which
// the supervisor's watcher asks this to find out.
func (c *Ctl) Status(ctx context.Context) (Status, error) {
	out, err := c.run(ctx, nil, StatusArgs()...)
	if err != nil {
		return Status{}, err
	}

	return ParseStatus(out), nil
}

// Peers lists peers eligible for data exchange (`anchorctl peers -wide -ids`).
// Returns nil, nil when no anchor is running.
func (c *Ctl) Peers(ctx context.Context) ([]Peer, error) {
	out, err := c.run(ctx, nil, PeersArgs()...)
	if err != nil {
		if said(err, notRunning) {
			return nil, nil
		}

		return nil, err
	}

	return ParsePeers(out), nil
}

// Stop closes the anchor. The daemon stays up, and nothing running is not an error.
//
// Worth doing even when the process is about to be killed anyway: a closed anchor
// says goodbye, and a departure that is announced saves every peer from working it
// out by timeout.
func (c *Ctl) Stop(ctx context.Context) error {
	_, err := c.run(ctx, nil, StopArgs()...)

	return err
}

// DataStart starts the managed PQC RAID data node rooted at dir.
// It returns only the parsed DataStatus; any one-time AWS_SECRET_ACCESS_KEY line emitted
// by `anchorctl data -start` is discarded and never returned or logged. Any static S3 secret
// access key is passed via ANCHOR_S3_SECRET_KEY in the child environment rather than argv.
func (c *Ctl) DataStart(ctx context.Context, dir string, d *config.DataNode) (DataStatus, error) {
	var extraEnv []string
	if d != nil && d.S3Listen != "" && d.S3AccessKeyID != "" && d.S3SecretAccessKey != "" {
		extraEnv = []string{S3SecretEnv + "=" + d.S3SecretAccessKey}
	}

	out, err := c.runWithEnv(ctx, nil, extraEnv, DataStartArgs(dir, d)...)
	if err != nil {
		var e *Error
		if d != nil && d.S3SecretAccessKey != "" && errors.As(err, &e) {
			e.Stderr = strings.ReplaceAll(e.Stderr, d.S3SecretAccessKey, "<redacted>")
		}

		return DataStatus{}, err
	}

	return ParseDataStatus(out), nil
}

// DataStop stops the managed data node. Calling it when no data node is running is not an error.
func (c *Ctl) DataStop(ctx context.Context) error {
	_, err := c.run(ctx, nil, DataStopArgs()...)
	if said(err, dataNotRunningHint) {
		return nil
	}

	return err
}

// DataStatus queries the managed data node state.
func (c *Ctl) DataStatus(ctx context.Context) (DataStatus, error) {
	out, err := c.run(ctx, nil, DataStatusArgs()...)
	if err != nil {
		return DataStatus{}, err
	}

	return ParseDataStatus(out), nil
}

// RotateS3Keys rotates the running DataNode S3 gateway SigV4 credentials live without
// restarting the listener. The returned RotatedS3Credentials redacts the secret on format.
func (c *Ctl) RotateS3Keys(ctx context.Context) (RotatedS3Credentials, error) {
	out, err := c.run(ctx, nil, DataRotateS3KeysArgs()...)
	if err != nil {
		return RotatedS3Credentials{}, err
	}

	return ParseRotatedS3Credentials(out)
}

const dataNotRunningHint = "data node is not running"

// ObserveStart starts the daemon's observer under env, the machine's manifest, or starts it
// again with o, and returns the AnchorID it observes as: the identity its credential names,
// which a renewal asks for by, and which only the observer reports where no anchor runs. A
// host that will not let the daemon capture is refused, with anchorctl's own explanation on
// stderr.
func (c *Ctl) ObserveStart(ctx context.Context, env config.Envelope, o config.Observer) (string, error) {
	out, err := c.run(ctx, env, ObserveStartArgs(o)...)
	if err != nil {
		return "", err
	}

	return ParseObserving(out), nil
}

// ObserveRenew installs a renewed chain on the running observer, hot. An observer that is not
// running has nothing to renew, which is not an error: it is started under the manifest on
// disk when it next starts.
func (c *Ctl) ObserveRenew(ctx context.Context, chain []byte) error {
	_, err := c.run(ctx, chain, ObserveRenewArgs()...)
	if said(err, notObservingHint) {
		return nil
	}

	return err
}

// notObservingHint is how anchord refuses REASON_NOT_OBSERVING: a renewal for an observer
// that is not running.
const notObservingHint = "not observing, so there is no credential to renew"

// notRunning is anchord's refusal for REASON_NOT_RUNNING, which every one of its services
// gives in these words: a call that needs an anchor, where the daemon holds none.
const notRunning = "no anchor is running"

// said reports whether err is anchorctl refusing in words that include these.
func said(err error, words string) bool {
	var e *Error

	return errors.As(err, &e) && strings.Contains(e.Stderr, words)
}

// credRefusals are anchor's words for a credential it will not run an anchor on, at a start or
// a renewal: the messages of its ErrCredRefused (one that does not verify, for another AnchorID
// among them), ErrCredMoved (another place in the realm tree), ErrCredTaints (other taints),
// ErrProtectCapability (missing protect capability), ErrDataNodeCapability (missing datanode
// capability), ErrRealmRootPinned (another tree) and ErrNoCred (none at all), which anchord's
// refusals carry and anchorctl relays.
var credRefusals = []string{
	"the realm credential was refused",
	"names a different realm path",
	"does not grant this anchor's taints",
	"does not grant protect",
	"does not grant datanode",
	"is not the pinned genesis",
	"this realm requires a realm credential",
}

// CredRefused reports whether err is anchorctl relaying anchor's refusal of the credential it
// was handed, rather than a run that failed for another reason.
func CredRefused(err error) bool {
	var e *Error

	return errors.As(err, &e) && CredRefusal(e.Stderr)
}

// notYetValid is anchor's word for a credential whose validity has not begun by the host's
// clock (realm's ErrCredNotYet), which ErrCredRefused wraps: a clock behind, as at a boot before
// it is set, which time fixes.
const notYetValid = "credential is not valid yet"

// NotYetValid reports whether err is anchorctl relaying anchor's refusal of a credential that is
// not valid yet by the host's clock: a refusal of the credential (CredRefused) that the clock,
// not the credential, may be wrong about.
func NotYetValid(err error) bool { return said(err, notYetValid) }

// CredRefusal reports whether words -- anchorctl's, or the supervisor's for a start it gave up
// on, anchor's among them -- are anchor's refusal of a credential.
func CredRefusal(words string) bool {
	return slices.ContainsFunc(credRefusals, func(refusal string) bool { return strings.Contains(words, refusal) })
}

// ObserveStop stops the observer, which records and ends every flow it holds. Not
// observing is not an error.
//
// Worth doing before the daemon is killed rather than signalled: on Windows the capture
// is a kernel trace session, and one whose process was killed goes on copying every
// packet until something stops it.
func (c *Ctl) ObserveStop(ctx context.Context) error {
	_, err := c.run(ctx, nil, ObserveStopArgs()...)

	return err
}

// Export points the running daemon's export at endpoint; see ExportArgs.
func (c *Ctl) Export(ctx context.Context, endpoint string, insecure bool, signals []string) error {
	_, err := c.run(ctx, nil, ExportArgs(endpoint, insecure, signals)...)

	return err
}

// Renew installs a fresh credential on the running anchor, hot: SetRealmCred rather
// than a restart, so not one session is lost. An anchor that is not running -- one that does
// not come up beside the observer, or one being rebuilt or given up on -- has nothing to renew,
// which is not an error: it starts under the manifest on disk, as ObserveRenew's observer does.
//
// chain is the credential itself, raw, not base64: the API sends base64 and the client
// decodes it on the way in. Getting that backwards produces a credential the daemon
// refuses, with nothing saying the encoding is why.
func (c *Ctl) Renew(ctx context.Context, chain []byte) error {
	_, err := c.RenewRunning(ctx, chain)

	return err
}

// Renewed is what a renewal found: whether an anchor was running to take the chain, and when
// the chain the anchor took expires by anchor's own reading of it, zero where it said none.
type Renewed struct {
	Ran        bool
	WorksUntil time.Time
}

// RenewRunning is Renew, saying whether an anchor was running to take chain -- not, and no
// error, where anchord holds none, so nothing was installed or checked -- and when the chain
// it took expires (ParseRenewed).
func (c *Ctl) RenewRunning(ctx context.Context, chain []byte) (Renewed, error) {
	out, err := c.run(ctx, chain, RenewArgs()...)

	switch {
	case said(err, notRunning):
		return Renewed{}, nil
	case err != nil:
		return Renewed{Ran: true}, err
	}

	return Renewed{Ran: true, WorksUntil: ParseRenewed(out)}, nil
}

// WatchEvents streams `anchorctl events` until ctx is canceled or the process exits, invoking
// onEvent for each parsed event kind and detail. A clean EOF or context cancellation returns nil
// or ctx.Err() after waiting for the child process to exit.
func (c *Ctl) WatchEvents(ctx context.Context, onEvent func(kind, detail string)) error {
	args := EventsArgs()
	cmd := exec.CommandContext(ctx, c.Bin, args...)
	cmd.Env = c.Env()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}

	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf

	if err := cmd.Start(); err != nil {
		return &Error{Args: args, Err: err}
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64<<10), 256<<10)

	for scanner.Scan() {
		if kind, detail, ok := ParseEvent(scanner.Text()); ok && onEvent != nil {
			onEvent(kind, detail)
		}
	}

	scanErr := scanner.Err()
	if scanErr != nil && ctx.Err() == nil {
		_ = cmd.Process.Kill()
	}

	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if scanErr != nil {
		return fmt.Errorf("anchorctl events: read: %w", scanErr)
	}

	if waitErr != nil {
		return &Error{Args: args, Stderr: errBuf.String(), Err: waitErr}
	}

	return nil
}
