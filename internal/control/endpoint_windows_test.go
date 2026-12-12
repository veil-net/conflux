package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestTheControlPipeGrantsTheGroupAlone: the channel is a named pipe whose protected DACL grants
// SYSTEM and Administrators, and the control group read and write, and nobody else anything; and
// a pipe of its name that somebody made first is refused, never shared. Users stands in for the
// control group, which a test does not make.
func TestTheControlPipeGrantsTheGroupAlone(t *testing.T) {
	path := testPipe(t)

	ln, err := Listen(path, "Users")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	sd, err := windows.GetSecurityInfo(ln.(*pipeListener).next, windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}

	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}

	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the pipe's DACL is not protected")
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}

	users, _, _, err := windows.LookupSID("", "Users")
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]bool{"S-1-5-18": false, "S-1-5-32-544": false, users.String(): false}

	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}

		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()

		seen, ok := want[sid]
		if !ok || seen || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Errorf("the pipe grants %s (type %d, mask %#x), which it should not", sid, ace.Header.AceType, ace.Mask)
		}

		// The group reads and writes, and may not change who else may.
		const owns = windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | windows.GENERIC_ALL
		if sid == users.String() && ace.Mask&owns != 0 {
			t.Errorf("the pipe grants the group %#x, more than reading and writing", ace.Mask)
		}

		want[sid] = true
	}

	for sid, seen := range want {
		if !seen {
			t.Errorf("the pipe does not grant %s", sid)
		}
	}

	if second, err := Listen(path, "Users"); err == nil {
		second.Close()
		t.Error("a pipe of a name already served was made again")
	}
}

// testPipe is a pipe name of the test's own.
func testPipe(t *testing.T) string {
	t.Helper()

	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}

	return `\\.\pipe\conflux-test-` + hex.EncodeToString(b)
}

// counted is a Handler that answers everything OK, and counts what it was asked.
type counted struct{ asked *atomic.Int32 }

func (c counted) Status(context.Context, bool) Answer { c.asked.Add(1); return Answer{OK: true} }
func (c counted) Start(context.Context, bool) Answer  { c.asked.Add(1); return Answer{OK: true} }
func (c counted) Down(context.Context) Answer         { c.asked.Add(1); return Answer{OK: true} }

// TestAMemberAsksOnlyTheServicesPipe: a request reaches the supervisor over the pipe and is
// answered -- the test, an Administrator, served as one -- where the process serving the pipe is
// the conflux service's, as the SCM says; served by any other process, a member's own instance of
// the pipe, nothing is sent. Close then ends Serve's wait for a client.
func TestAMemberAsksOnlyTheServicesPipe(t *testing.T) {
	path := testPipe(t)

	ln, err := Listen(path, "Users")
	if err != nil {
		t.Fatal(err)
	}

	asked := new(atomic.Int32)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() { Serve(ctx, ln, "Users", counted{asked: asked}); close(done) }()

	defer func() {
		cancel()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not end once stopped")
		}
	}()

	was := serviceProcess
	defer func() { serviceProcess = was }()

	serviceProcess = func() (uint32, error) { return uint32(os.Getpid()) + 4, nil }

	if a, err := Ask(t.Context(), path, Request{Op: OpStatus}); err == nil {
		t.Fatalf("a pipe another process serves was asked, and answered %+v", a)
	}

	if n := asked.Load(); n != 0 {
		t.Fatalf("a pipe another process serves was sent %d requests", n)
	}

	serviceProcess = func() (uint32, error) { return uint32(os.Getpid()), nil }

	for range 3 {
		if a, err := Ask(t.Context(), path, Request{Op: OpStatus}); err != nil || !a.OK {
			t.Fatalf("the service's pipe answered %+v, %v", a, err)
		}
	}

	if n := asked.Load(); n != 3 {
		t.Fatalf("the service's pipe was asked %d times, want 3", n)
	}
}
