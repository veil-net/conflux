//go:build windows

package service

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

type fakeService struct {
	queryFn   func() (svc.Status, error)
	controlFn func(svc.Cmd) (svc.Status, error)
}

func (f *fakeService) Query() (svc.Status, error)            { return f.queryFn() }
func (f *fakeService) Control(c svc.Cmd) (svc.Status, error) { return f.controlFn(c) }

// TestStopServiceRetriesAfterNotActive: when Control(svc.Stop) answers
// ERROR_SERVICE_NOT_ACTIVE because the service was restarting under a new PID,
// stopService must send Control(svc.Stop) again once Query reports it running
// instead of treating the stop as sent and timing out.
func TestStopServiceRetriesAfterNotActive(t *testing.T) {
	var (
		queries  int
		controls int
		opened   []uint32
		closed   []windows.Handle
		waited   []windows.Handle
	)

	fs := &fakeService{
		queryFn: func() (svc.Status, error) {
			queries++
			switch queries {
			case 1, 2:
				// Initial query and openProc re-check for pid 100.
				return svc.Status{State: svc.Running, ProcessId: 100}, nil
			case 3, 4:
				// After first Control returned ERROR_SERVICE_NOT_ACTIVE, service is
				// running again under pid 200 (and openProc re-checks pid 200).
				return svc.Status{State: svc.Running, ProcessId: 200}, nil
			default:
				if controls < 2 {
					return svc.Status{State: svc.Running, ProcessId: 200}, nil
				}
				return svc.Status{State: svc.Stopped}, nil
			}
		},
		controlFn: func(c svc.Cmd) (svc.Status, error) {
			if c != svc.Stop {
				t.Fatalf("Control(%v), want svc.Stop", c)
			}
			controls++
			if controls == 1 {
				return svc.Status{}, windows.ERROR_SERVICE_NOT_ACTIVE
			}
			return svc.Status{State: svc.StopPending, ProcessId: 200}, nil
		},
	}

	ops := stopOps{
		openProc: func(pid uint32) (windows.Handle, error) {
			opened = append(opened, pid)
			return windows.Handle(pid), nil
		},
		waitProc: func(h windows.Handle, _ time.Duration) (uint32, error) {
			waited = append(waited, h)
			return windows.WAIT_OBJECT_0, nil
		},
		closeProc: func(h windows.Handle) error {
			closed = append(closed, h)
			return nil
		},
		timeout: 50 * time.Millisecond,
		poll:    time.Millisecond,
	}

	if err := stopServiceWith(fs, ops); err != nil {
		t.Fatalf("stopServiceWith = %v; want nil after retrying Stop on pid 200", err)
	}
	if controls != 2 {
		t.Errorf("controls = %d, want 2", controls)
	}
	if !slices.Equal(opened, []uint32{100, 200}) {
		t.Errorf("opened PIDs = %v, want [100 200]", opened)
	}
	if !slices.Equal(waited, []windows.Handle{200}) {
		t.Errorf("waited handles = %v, want [200]", waited)
	}
	if !slices.Equal(closed, []windows.Handle{100, 200}) {
		t.Errorf("closed handles = %v, want [100 200]", closed)
	}
}

func TestStopServiceAlreadyStopped(t *testing.T) {
	called := false
	fs := &fakeService{
		queryFn: func() (svc.Status, error) {
			return svc.Status{State: svc.Stopped}, nil
		},
		controlFn: func(svc.Cmd) (svc.Status, error) {
			called = true
			return svc.Status{}, nil
		},
	}

	ops := stopOps{timeout: 50 * time.Millisecond, poll: time.Millisecond}
	if err := stopServiceWith(fs, ops); err != nil {
		t.Fatalf("stopServiceWith = %v, want nil", err)
	}
	if called {
		t.Error("Control was called for an already stopped service")
	}
}

func TestEventSource(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		if err := eventSourceWith(func() error { return nil }); err != nil {
			t.Fatalf("eventSourceWith(nil) = %v, want nil", err)
		}
	})

	t.Run("already exists ignored", func(t *testing.T) {
		err := eventSourceWith(func() error {
			return errors.New("SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\conflux registry key already exists")
		})
		if err != nil {
			t.Fatalf("eventSourceWith(already exists) = %v, want nil", err)
		}
	})

	t.Run("other error returned", func(t *testing.T) {
		want := errors.New("access denied")
		err := eventSourceWith(func() error { return want })
		if !errors.Is(err, want) || !strings.Contains(err.Error(), "register the event source") {
			t.Fatalf("eventSourceWith(access denied) = %v, want wrapped %v", err, want)
		}
	})
}

func TestServiceDACLParsingAndRights(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(serviceDACL)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(serviceDACL): %v", err)
	}

	dacl, defaulted, err := sd.DACL()
	if err != nil {
		t.Fatalf("sd.DACL(): %v", err)
	}
	if dacl == nil || defaulted {
		t.Fatalf("DACL = %v, defaulted = %v; want explicit non-nil DACL", dacl, defaulted)
	}
	if dacl.AceCount != 4 {
		t.Fatalf("AceCount = %d, want 4", dacl.AceCount)
	}

	const (
		serviceChangeConfig  = 0x0002
		serviceStart         = 0x0010
		serviceStop          = 0x0020
		servicePauseContinue = 0x0040
		serviceQueryStatus   = 0x0004
		serviceQueryConfig   = 0x0001
		writeForbidden       = serviceChangeConfig | serviceStart | serviceStop | servicePauseContinue |
			windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
	)

	seen := map[string]windows.ACCESS_MASK{}
	for i := range dacl.AceCount {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatalf("GetAce(%d): %v", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Errorf("ACE %d type = %d, want ACCESS_ALLOWED_ACE_TYPE", i, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		seen[sid.String()] = ace.Mask
	}

	for _, tc := range []struct {
		sddl      string
		wantRead  windows.ACCESS_MASK
		wantAdmin bool
	}{
		{"S-1-5-18", serviceQueryConfig | serviceQueryStatus | serviceStart | serviceStop, true},     // SY
		{"S-1-5-32-544", serviceQueryConfig | serviceQueryStatus | serviceStart | serviceStop, true}, // BA
		{"S-1-5-4", serviceQueryConfig | serviceQueryStatus, false},                                  // IU
		{"S-1-5-6", serviceQueryConfig | serviceQueryStatus, false},                                  // SU
	} {
		mask, ok := seen[tc.sddl]
		if !ok {
			t.Errorf("missing ACE for %s", tc.sddl)
			continue
		}
		if mask&tc.wantRead != tc.wantRead {
			t.Errorf("%s mask = %#x, missing expected bits %#x", tc.sddl, mask, tc.wantRead)
		}
		if !tc.wantAdmin && mask&writeForbidden != 0 {
			t.Errorf("%s mask = %#x, grants forbidden control/write bits %#x", tc.sddl, mask, mask&writeForbidden)
		}
	}
}
