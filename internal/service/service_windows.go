//go:build windows

package service

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc/eventlog"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The display name has a space in it and the service name does not, deliberately: a
// name with one makes every sc.exe invocation quoting-sensitive for no benefit.
const (
	displayName = "VeilNet Conflux"
	description = "Joins this machine to a VeilNet overlay."
)

type scm struct{}

func newManager() Manager { return scm{} }

// ServiceName is the SCM entry conflux registers.
const ServiceName = "conflux"

func (scm) Install(exe string, args ...string) error {
	m, err := connect(windows.SC_MANAGER_ALL_ACCESS)
	if err != nil {
		return err
	}
	defer m.Disconnect()

	// ServiceType named, not left zero: CreateService fills it in, but UpdateConfig hands
	// it to ChangeServiceConfig as it is, which refuses a zero type, so every re-run of
	// up would fail to re-register an existing service.
	// SidType unrestricted: the service runs with NT SERVICE\conflux in its token, the SID
	// what it gives anchord's own token is named for.
	cfg := mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		DisplayName:      displayName,
		Description:      description,
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "LocalSystem",
		Dependencies:     []string{"Tcpip", "Dnscache", "NSI"},
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}

	// Where the service's output goes: the Application event log, under its own name.
	if err := eventSource(); err != nil {
		return err
	}

	// Already there is not a failure; it is an upgrade.
	if existing, err := m.OpenService(ServiceName); err == nil {
		defer existing.Close()

		// Composed the way CreateService composes it below, so an upgrade registers the
		// same command line a fresh install would.
		cfg.BinaryPathName = windows.ComposeCommandLine(append([]string{exe}, args...))

		if err := existing.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("update the service: %w", err)
		}

		return protect(existing)
	}

	// CreateService appends the arguments: `serve`.
	s, err := m.CreateService(ServiceName, exe, cfg, args...)
	if err != nil {
		return fmt.Errorf("create the service: %w", err)
	}
	defer s.Close()

	return protect(s)
}

// serviceDACL is who may do what with the service: SYSTEM and the Administrators control
// it, and an interactive or a service account may ask it what it is and how it runs, and
// nothing more -- not start it, stop it, or change it. Windows' own default for a new
// service, set explicitly so a DACL somebody widened since is put back at the next install
// or start.
const serviceDACL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
	"(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"

// protect gives the service its DACL and its recovery actions.
func protect(s *mgr.Service) error {
	sd, err := windows.SecurityDescriptorFromString(serviceDACL)
	if err != nil {
		return err
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}

	if err := windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("set the service's DACL: %w", err)
	}

	return recovery(s)
}

// recovery tells the SCM to restart conflux when it fails: when it dies, and when it
// stops with an error -- the supervisor's exit 1, a failure the next start may not meet,
// which without the non-crash flag the SCM would record and leave stopped. A supervisor
// that ends on nothing to start, or on a configuration no restart changes, stops without
// one (cli.scmExit), so it is not restarted into the same answer. The last action repeats.
func recovery(s *mgr.Service) error {
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400); err != nil {
		return err
	}

	return s.SetRecoveryActionsOnNonCrashFailures(true)
}

// connect opens the service manager with the access given: all of it for the verbs that
// change the service, and only what a status needs for the ones that read it, which an
// account that is not an administrator is also granted.
func connect(access uint32) (*mgr.Mgr, error) {
	h, err := windows.OpenSCManager(nil, nil, access)
	if err != nil {
		return nil, fmt.Errorf("connect to the service manager: %w", err)
	}

	return &mgr.Mgr{Handle: h}, nil
}

// withService runs f on the conflux service, opened with access, from a service manager
// connected with scAccess. A service that is not registered is ERROR_SERVICE_DOES_NOT_EXIST.
func withService(scAccess, access uint32, f func(*mgr.Service) error) error {
	m, err := connect(scAccess)
	if err != nil {
		return err
	}
	defer m.Disconnect()

	name := ServiceName

	h, err := windows.OpenService(m.Handle, windows.StringToUTF16Ptr(name), access)
	if err != nil {
		return err
	}

	s := &mgr.Service{Name: name, Handle: h}
	defer s.Close()

	return f(s)
}

// stopService stops the service and returns once its process has gone, so that what
// comes next -- a start, the deletion, removing the directory conflux.exe and anchord.exe
// are in -- never meets the old one still running. Already stopped is success.
//
// The SCM reports Stopped from inside the process, before it exits: waiting for the state
// alone would race the process for its own files. Its handle is opened before the stop is
// asked for, and kept only if the service still names that pid after, so it cannot be a
// process given the pid since.
type stopTarget interface {
	Query() (svc.Status, error)
	Control(svc.Cmd) (svc.Status, error)
}

type stopOps struct {
	openProc  func(pid uint32) (windows.Handle, error)
	waitProc  func(windows.Handle, time.Duration) (uint32, error)
	closeProc func(windows.Handle) error
	timeout   time.Duration
	poll      time.Duration
}

var defaultStopOps = stopOps{
	openProc: func(pid uint32) (windows.Handle, error) {
		return windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	},
	waitProc: func(h windows.Handle, wait time.Duration) (uint32, error) {
		return windows.WaitForSingleObject(h, uint32(wait.Milliseconds()))
	},
	closeProc: windows.CloseHandle,
	timeout:   45 * time.Second,
	poll:      300 * time.Millisecond,
}

func stopService(s *mgr.Service) error {
	return stopServiceWith(s, defaultStopOps)
}

func stopServiceWith(s stopTarget, ops stopOps) error {
	status, err := s.Query()
	if err != nil {
		return err
	}

	if status.State == svc.Stopped {
		return nil
	}

	var (
		proc    windows.Handle
		procPID uint32
	)
	defer func() {
		if proc != 0 {
			_ = ops.closeProc(proc)
		}
	}()

	openProc := func(pid uint32) {
		if pid == 0 || pid == procPID {
			return
		}

		if proc != 0 {
			_ = ops.closeProc(proc)
			proc = 0
			procPID = 0
		}

		if h, err := ops.openProc(pid); err == nil {
			if again, err := s.Query(); err == nil && again.ProcessId == pid {
				proc = h
				procPID = pid
			} else {
				_ = ops.closeProc(h)
			}
		}
	}

	openProc(status.ProcessId)

	// The handler's own stop budget is thirty seconds; the rest is the process's exit.
	deadline := time.Now().Add(ops.timeout)

	for asked := false; ; time.Sleep(ops.poll) {
		if !asked {
			switch _, err := s.Control(svc.Stop); {
			case err == nil:
				asked = true
			case errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE), errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL):
				// Between states, or restarted under a new PID before Stop landed; asked again on the next round.
			default:
				return err
			}
		}

		status, err := s.Query()
		if err != nil {
			return err
		}

		openProc(status.ProcessId)

		if status.State == svc.Stopped {
			break
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("the service did not stop within %s", ops.timeout)
		}
	}

	if proc != 0 {
		wait := max(time.Until(deadline), time.Second)

		if event, err := ops.waitProc(proc, wait); err != nil || event != windows.WAIT_OBJECT_0 {
			return errors.New("the service reported it had stopped and its process did not exit")
		}
	}

	return nil
}

func (scm) Remove() error {
	err := withService(windows.SC_MANAGER_ALL_ACCESS, windows.SERVICE_ALL_ACCESS, func(s *mgr.Service) error {
		// The deletion goes ahead whatever the stop says, and a service still running is
		// deleted once it stops; but a stop that failed is said, since a supervisor still
		// running holds files reset or uninstall is about to remove.
		return errors.Join(stopService(s), s.Delete())
	})
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		err = nil // already gone, which is what was asked for
	}

	// The event source the service wrote under. What it wrote is the Application log's, which
	// the system keeps and trims.
	if rerr := eventlog.Remove(ServiceName); rerr != nil && !errors.Is(rerr, windows.ERROR_FILE_NOT_FOUND) {
		err = errors.Join(err, fmt.Errorf("remove the event source: %w", rerr))
	}

	return err
}

// eventSource registers conflux as a source in the Application event log, which the
// service writes its output to (cli.serveAsService), with the system's own message file;
// one already there is kept.
func eventSource() error {
	return eventSourceWith(func() error {
		return eventlog.InstallAsEventCreate(ServiceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	})
}

func eventSourceWith(install func() error) error {
	err := install()
	if err != nil && !strings.Contains(err.Error(), "already exists") {
		return fmt.Errorf("register the event source: %w", err)
	}

	return nil
}

func (scm) Stop() error {
	return notRegistered(withService(windows.SC_MANAGER_ALL_ACCESS, windows.SERVICE_ALL_ACCESS, stopService))
}

func (scm) Restart() error {
	return notRegistered(withService(windows.SC_MANAGER_ALL_ACCESS, windows.SERVICE_ALL_ACCESS, func(s *mgr.Service) error {
		if err := stopService(s); err != nil {
			return err
		}

		return s.Start()
	}))
}

func notRegistered(err error) error {
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("the conflux service is not registered: %w", err)
	}

	return err
}

// ProcessID is the process the conflux service runs as, as the SCM says, or 0 where it runs none.
// The service's DACL gives its status to the interactive and service users and the administrators
// alone: an account signed in otherwise (a network or batch logon) is refused.
func ProcessID() (uint32, error) {
	var pid uint32

	err := withService(windows.SC_MANAGER_CONNECT, windows.SERVICE_QUERY_STATUS, func(s *mgr.Service) error {
		status, err := s.Query()
		pid = status.ProcessId

		return err
	})

	return pid, err
}

func (scm) Installed() (bool, error) {
	err := withService(windows.SC_MANAGER_CONNECT, windows.SERVICE_QUERY_STATUS, func(*mgr.Service) error { return nil })

	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return false, nil
	default:
		return false, err
	}
}

// Describe asks the SCM once whether the service exists and whether it runs.
func (scm) Describe() string {
	var described string

	err := withService(windows.SC_MANAGER_CONNECT, windows.SERVICE_QUERY_STATUS, func(s *mgr.Service) error {
		described = fmt.Sprintf("installed, not running (service: %s, automatic at boot)", ServiceName)

		if status, err := s.Query(); err == nil && (status.State == svc.Running || status.State == svc.StartPending) {
			described = fmt.Sprintf("running (service: %s, automatic at boot)", ServiceName)
		}

		return nil
	})

	switch {
	case err == nil:
		return described
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return "not installed"
	default:
		return "unknown: " + err.Error()
	}
}

// LogHint reads what the service wrote to the Application event log, oldest first.
func (scm) LogHint() string {
	return `Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='` + ServiceName +
		`'} -MaxEvents 50 | Sort-Object TimeCreated | Format-Table TimeCreated, Message -Wrap`
}

// Reconcile is Install, which updates the registered configuration and its recovery actions
// and starts nothing, so the running service may call it.
func (scm) Reconcile(exe string, args ...string) error { return scm{}.Install(exe, args...) }
