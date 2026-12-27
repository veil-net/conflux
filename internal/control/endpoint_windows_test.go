package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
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

// TestPipeInstanceErrorReturnsZeroHandle: CreateNamedPipe returns InvalidHandle on error; instance
// normalises that to 0 so Accept's l.next == 0 recovery and Close's l.next != 0 guard never see a
// sentinel handle.
func TestPipeInstanceErrorReturnsZeroHandle(t *testing.T) {
	path := testPipe(t)

	ln, err := Listen(path, "Users")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	h, err := ln.(*pipeListener).instance(true)
	if err == nil {
		_ = windows.CloseHandle(h)

		t.Fatal("instance(true) succeeded for an already-served pipe")
	}

	if h != 0 {
		t.Fatalf("instance error returned handle %#x, want 0", h)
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
func (c counted) Exit(context.Context, bool) Answer   { c.asked.Add(1); return Answer{OK: true} }

func (c counted) PushRenewal(context.Context, Request) Answer {
	c.asked.Add(1)
	return Answer{OK: true}
}

func (c counted) InstallCredential(context.Context, Request) Answer {
	c.asked.Add(1)

	return Answer{OK: true}
}

func (c counted) Peers(context.Context) Answer {
	c.asked.Add(1)

	return Answer{OK: true}
}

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

// TestAPipeTheAdministratorsDoNotOwnIsNotAsked: a pipe of the channel's name that somebody made
// while the name was free, owned by whoever made it, is not asked, even served from the process
// id the service manager names: a process id can be the service's by the time a client asks.
func TestAPipeTheAdministratorsDoNotOwnIsNotAsked(t *testing.T) {
	path := testPipe(t)

	token := windows.GetCurrentProcessToken()

	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}

	sd, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;GA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}

	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}

	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}

	h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT, 1, 4096, 4096, 0, sa)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)

	was := serviceProcess
	defer func() { serviceProcess = was }()

	serviceProcess = func() (uint32, error) { return uint32(os.Getpid()), nil }

	_, err = Ask(t.Context(), path, Request{Op: OpStatus})
	if err == nil || !strings.Contains(err.Error(), "not by the Administrators") {
		t.Fatalf("a pipe its creator owns was asked: %v", err)
	}
}
