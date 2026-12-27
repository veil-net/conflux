//go:build linux || darwin

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestMain makes the test binary a client, where a test runs it as one: it sends the request in
// CONFLUX_TEST_CONTROL_ASK to the socket in CONFLUX_TEST_CONTROL_AT, as whatever account it was
// started as, and prints the answer.
func TestMain(m *testing.M) {
	if at := os.Getenv("CONFLUX_TEST_CONTROL_AT"); at != "" {
		c, err := net.Dial("unix", at)
		if err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(3)
		}

		_, _ = io.WriteString(c, os.Getenv("CONFLUX_TEST_CONTROL_ASK"))
		_, _ = io.Copy(os.Stdout, c)

		os.Exit(0)
	}

	os.Exit(m.Run())
}

// served is a Handler that answers status with what it was asked, and counts what it was asked.
type served struct{ asked chan string }

func (s served) Status(_ context.Context, report bool) Answer {
	s.asked <- OpStatus

	return Answer{OK: true, Status: &Status{Installed: true}, Report: map[bool]string{true: "report"}[report]}
}

func (s served) Start(context.Context, bool) Answer { s.asked <- OpStart; return Answer{OK: true} }
func (s served) Down(context.Context) Answer        { s.asked <- OpDown; return Answer{OK: true} }

func (s served) Exit(context.Context, bool) Answer { s.asked <- OpExit; return Answer{OK: true} }

func (s served) PushRenewal(context.Context, Request) Answer {
	s.asked <- OpPushRenewal

	return Answer{OK: true}
}

func (s served) InstallCredential(context.Context, Request) Answer {
	s.asked <- OpInstallCredential

	return Answer{OK: true}
}

func (s served) Peers(context.Context) Answer {
	s.asked <- OpPeers

	return Answer{OK: true}
}

// TestANonMemberIsRefusedByItsCredentials: who is at the other end is read from the kernel's
// credentials for the connection -- its uid, its group and its supplementary groups -- never from
// anything it says: root is always served, a member of the control group by its primary or a
// supplementary group is served, and anybody else is answered refused-not-member, and nothing it
// asked is done. The socket is opened to everybody here, so a non-member reaches the check the
// kernel's 0660 otherwise refuses it before.
func TestANonMemberIsRefusedByItsCredentials(t *testing.T) {
	asked := make(chan string, 8)
	path := openSocket(t, served{asked: asked}, groupOf(t, os.Getegid()))

	member, outsider := clients(t, path)

	for name, run := range map[string]func(string) []byte{"a member": member, "a non-member": outsider} {
		var a Answer
		if out := run(`{"op":"status"}`); json.Unmarshal(out, &a) != nil {
			t.Fatalf("%s's answer is not JSON: %q", name, out)
		} else if name == "a member" && (!a.OK || a.Status == nil) {
			t.Errorf("%s was not served: %+v", name, a)
		} else if name == "a non-member" && (a.OK || a.Reason != ReasonNotMember || a.Status != nil) {
			t.Errorf("%s was answered %+v, want refused-not-member", name, a)
		}
	}

	if got := drain(asked); !slices.Equal(got, []string{OpStatus}) {
		t.Errorf("the handler was asked %q, want the member's status alone", got)
	}
}

// clients are a member and a non-member of the group openSocket was given, each a function that
// sends a request and returns the answer: as root, children of the test run as nobody, given
// the group as a supplementary group or no group at all; as anybody else, the test itself, a
// member by its own group, and a client of a socket whose group is root's, which it is not in.
func clients(t *testing.T, path string) (member, outsider func(string) []byte) {
	t.Helper()

	if os.Geteuid() == 0 {
		exe := shareable(t)
		gid := uint32(os.Getegid())

		as := func(groups ...uint32) func(string) []byte {
			return func(req string) []byte {
				return child(t, exe, path, req, &syscall.Credential{Uid: 65534, Gid: 65534, Groups: groups})
			}
		}

		return as(gid), as()
	}

	gids, err := os.Getgroups()
	if err != nil || os.Getegid() == 0 || slices.Contains(gids, 0) {
		t.Fatalf("this account (gid %d, groups %v) is in group 0 and cannot be a non-member here", os.Getegid(), gids)
	}

	root := openSocket(t, served{asked: make(chan string, 8)}, groupOf(t, 0))

	return func(req string) []byte { return ask(t, path, req) },
		func(req string) []byte { return ask(t, root, req) }
}

// TestASocketRootDoesNotServeIsNotAsked: a member's conflux talks only to a socket root serves --
// the supervisor's -- and never sends a request to, or prints the answer of, one another account
// serves at the path. Run as an account other than root.
func TestASocketRootDoesNotServeIsNotAsked(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the test serves the socket as itself, and root's is the one that is asked")
	}

	asked := make(chan string, 8)
	path := openSocket(t, served{asked: asked}, groupOf(t, os.Getegid()))

	if a, err := Ask(t.Context(), path, Request{Op: OpStatus}); err == nil {
		t.Fatalf("a socket served by uid %d was asked, and answered %+v", os.Geteuid(), a)
	}

	if got := drain(asked); len(got) != 0 {
		t.Errorf("the socket was asked %q", got)
	}
}

// panicking is a Handler whose every answer panics.
type panicking struct{}

func (panicking) Status(context.Context, bool) Answer               { panic("status") }
func (panicking) Start(context.Context, bool) Answer                { panic("start") }
func (panicking) Down(context.Context) Answer                       { panic("down") }
func (panicking) InstallCredential(context.Context, Request) Answer { panic("install-credential") }
func (panicking) Exit(context.Context, bool) Answer                 { panic("exit") }
func (panicking) PushRenewal(context.Context, Request) Answer       { panic("push-renewal") }
func (panicking) Peers(context.Context) Answer                      { panic("peers") }

// TestAHandlerThatPanicsAnswersFailed: a request whose handling panics is answered failed, and
// the supervisor -- and the anchor under it -- goes on: the next request is answered too.
func TestAHandlerThatPanicsAnswersFailed(t *testing.T) {
	path := openSocket(t, panicking{}, groupOf(t, os.Getegid()))

	for range 2 {
		var a Answer
		if err := json.Unmarshal(ask(t, path, `{"op":"status"}`), &a); err != nil {
			t.Fatal(err)
		}

		if a.OK || a.Reason != ReasonFailed {
			t.Fatalf("a handler that panicked answered %+v, want %q", a, ReasonFailed)
		}
	}
}

// slow is a Handler whose status takes until release is closed, and counts how many run at once.
type slow struct {
	release   chan struct{}
	now, most *atomic.Int32
}

// Start is the slow one, counted while it runs; a plain status answers at once.
func (s slow) Start(context.Context, bool) Answer {
	n := s.now.Add(1)
	defer s.now.Add(-1)

	for m := s.most.Load(); n > m && !s.most.CompareAndSwap(m, n); m = s.most.Load() {
	}

	<-s.release

	return Answer{OK: true}
}

func (slow) Status(context.Context, bool) Answer               { return Answer{OK: true} }
func (slow) Down(context.Context) Answer                       { return Answer{OK: true} }
func (slow) InstallCredential(context.Context, Request) Answer { return Answer{OK: true} }
func (slow) Exit(context.Context, bool) Answer                 { return Answer{OK: true} }
func (slow) PushRenewal(context.Context, Request) Answer       { return Answer{OK: true} }
func (slow) Peers(context.Context) Answer                      { return Answer{OK: true} }

// TestTheChannelActsOnAFewRequestsAtOnce: however many requests a member sends at once, the
// supervisor acts on four at a time -- each a conflux status run as root, or a start that waits
// for the anchor -- and answers the rest in their turn, every one; a plain status, which reads a
// few files, is answered at once beside them.
func TestTheChannelActsOnAFewRequestsAtOnce(t *testing.T) {
	h := slow{release: make(chan struct{}), now: new(atomic.Int32), most: new(atomic.Int32)}
	path := openSocket(t, h, groupOf(t, os.Getegid()))

	const asked = 12

	answers := make(chan string, asked)

	for range asked {
		go func() { answers <- tryAsk(path, `{"op":"start"}`) }()
	}

	for deadline := time.Now().Add(5 * time.Second); h.now.Load() < maxBusy && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}

	time.Sleep(200 * time.Millisecond)

	if now := h.now.Load(); now != maxBusy {
		t.Errorf("%d starts were being acted on at once, want %d", now, maxBusy)
	}

	if got := string(ask(t, path, `{"op":"status"}`)); !strings.Contains(got, `"ok":true`) {
		t.Errorf("a plain status beside four starts answered %q, want ok", got)
	}

	close(h.release)

	for range asked {
		if got := <-answers; !strings.Contains(got, `"ok":true`) {
			t.Errorf("a start that waited its turn answered %q, want ok", got)
		}
	}

	if most := h.most.Load(); most != maxBusy {
		t.Errorf("at most %d starts were acted on at once, want %d", most, maxBusy)
	}
}

type manyPeers struct{ peers []Peer }

func (manyPeers) Status(context.Context, bool) Answer               { return Answer{OK: true} }
func (manyPeers) Start(context.Context, bool) Answer                { return Answer{OK: true} }
func (manyPeers) Down(context.Context) Answer                       { return Answer{OK: true} }
func (manyPeers) InstallCredential(context.Context, Request) Answer { return Answer{OK: true} }
func (manyPeers) Exit(context.Context, bool) Answer                 { return Answer{OK: true} }
func (manyPeers) PushRenewal(context.Context, Request) Answer       { return Answer{OK: true} }
func (m manyPeers) Peers(context.Context) Answer                    { return Answer{OK: true, Peers: m.peers} }

// TestLargePeersAnswerFitsMaxAnswer verifies that Ask reads a 5,000-peer response (> 1 MiB JSON)
// without truncating mid-stream.
func TestLargePeersAnswerFitsMaxAnswer(t *testing.T) {
	list := make([]Peer, 5000)
	for i := range list {
		list[i] = Peer{
			ID:           "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq",
			OverlayIPv6:  "fdb5:6fb7:2472:a322:909e:562a:2be3:2f07",
			OverlayIPv4:  "10.128.99.2",
			Connected:    true,
			OffersRelay:  true,
			Carrier:      "fallback-h2",
			Reachability: "nat-symmetric",
			RTT:          "123ms",
		}
	}

	path := openSocket(t, manyPeers{peers: list}, groupOf(t, os.Getegid()))
	was := ServingUID
	ServingUID = uint32(os.Geteuid())
	t.Cleanup(func() { ServingUID = was })

	a, err := Ask(t.Context(), path, Request{Op: OpPeers})
	if err != nil {
		t.Fatalf("Ask(peers, 5000) failed: %v", err)
	}

	if !a.OK || len(a.Peers) != len(list) {
		t.Fatalf("Ask(peers, 5000) = ok:%v len:%d, want ok:true len:%d", a.OK, len(a.Peers), len(list))
	}
}

// tryAsk is ask for another goroutine than the test's: what it answered, or what went wrong.
func tryAsk(path, req string) string {
	c, err := net.Dial("unix", path)
	if err != nil {
		return err.Error()
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := io.WriteString(c, req); err != nil {
		return err.Error()
	}

	out, err := io.ReadAll(c)
	if err != nil {
		return err.Error()
	}

	return string(out)
}

// openSocket serves h at a socket of the test's own, for group, opened to everybody, and returns
// where it is. The file is given the test's own group, which any account may give it, and then
// opened to everybody: who is served is the credentials' answer alone, here, not the file's.
func openSocket(t *testing.T, h Handler, group string) string {
	t.Helper()

	dir := reachable(t)
	path := filepath.Join(dir, "c", "control.sock")

	ln, err := Listen(path, groupOf(t, os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { Serve(ctx, ln, group, h); close(done) }()

	t.Cleanup(func() { cancel(); <-done })

	return path
}

// ask sends req to the socket at path and returns the answer.
func ask(t *testing.T, path, req string) []byte {
	t.Helper()

	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}

	out, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// child runs the test binary at exe as cred, a client of the socket at path.
func child(t *testing.T, exe, path, req string, cred *syscall.Credential) []byte {
	t.Helper()

	cmd := exec.Command(exe)
	cmd.Env = []string{"CONFLUX_TEST_CONTROL_AT=" + path, "CONFLUX_TEST_CONTROL_ASK=" + req}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the client as uid %d: %v: %s", cred.Uid, err, stderr.String())
	}

	return out
}

// shareable is a copy of the test binary that another account can run.
func shareable(t *testing.T) string {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}

	exe := filepath.Join(reachable(t), "control.test")
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}

	return exe
}

// reachable is a directory of the test's own that every account can pass through. It is made
// in /tmp, not the test's temporary directory: on macOS that is under /var/folders, which is
// neither the test's to open to others nor short enough for a socket's path (104 bytes there).
// It is given the test's own group: on macOS what is made in a directory takes the directory's
// group, and /tmp's is wheel, which a socket made there would have without being given it.
func reachable(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "cfx-")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	if err := os.Chown(dir, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	return dir
}

func groupOf(t *testing.T, gid int) string {
	t.Helper()

	g, err := user.LookupGroupId(strconv.Itoa(gid))
	if err != nil {
		t.Fatal(err)
	}

	return g.Name
}

func drain(c chan string) []string {
	var out []string

	for {
		select {
		case s := <-c:
			out = append(out, s)
		default:
			return out
		}
	}
}
