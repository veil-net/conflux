package account

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

func TestNetError(t *testing.T) {
	for _, tc := range []struct {
		name      string
		code      uintptr
		wantNERR  bool
		wantSub   string
		wantErrno syscall.Errno
	}{
		{
			name:     "nerrBase lower bound",
			code:     nerrBase,
			wantNERR: true,
			wantSub:  "network error 2100 (net helpmsg 2100)",
		},
		{
			name:     "nerrGroupExists",
			code:     nerrGroupExists,
			wantNERR: true,
			wantSub:  "network error 2223 (net helpmsg 2223)",
		},
		{
			name:     "nerrMax minus one upper bound",
			code:     nerrMax - 1,
			wantNERR: true,
			wantSub:  "network error 2999 (net helpmsg 2999)",
		},
		{
			name:      "below nerrBase formats as Win32 errno",
			code:      nerrBase - 1,
			wantErrno: syscall.Errno(nerrBase - 1),
		},
		{
			name:      "nerrMax formats as Win32 errno",
			code:      nerrMax,
			wantErrno: syscall.Errno(nerrMax),
		},
		{
			name:      "access denied formats as Win32 errno",
			code:      uintptr(syscall.ERROR_ACCESS_DENIED),
			wantErrno: syscall.ERROR_ACCESS_DENIED,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := netError("NetLocalGroupAdd", tc.code)
			if err == nil {
				t.Fatal("netError returned nil")
			}
			if !strings.HasPrefix(err.Error(), "NetLocalGroupAdd: ") {
				t.Errorf("err = %q, want NetLocalGroupAdd prefix", err.Error())
			}

			if tc.wantNERR {
				if !strings.Contains(err.Error(), tc.wantSub) {
					t.Errorf("err = %q, want substring %q", err.Error(), tc.wantSub)
				}
				var errno syscall.Errno
				if errors.As(err, &errno) {
					t.Errorf("err = %q unexpectedly wrapped syscall.Errno %d", err.Error(), errno)
				}
				return
			}

			if !errors.Is(err, tc.wantErrno) {
				t.Errorf("err = %v, want errors.Is(_, %d)", err, tc.wantErrno)
			}
			if strings.Contains(err.Error(), "net helpmsg") {
				t.Errorf("err = %q unexpectedly formatted as network error", err.Error())
			}
		})
	}
}
