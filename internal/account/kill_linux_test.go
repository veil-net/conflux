package account

import (
	"os"
	"slices"
	"testing"
)

func TestProcessesOfFindsSelf(t *testing.T) {
	pids, err := processesOf(os.Getuid())
	if err != nil {
		t.Fatalf("processesOf: %v", err)
	}

	if !slices.Contains(pids, os.Getpid()) {
		t.Errorf("processesOf(%d) did not include self pid %d", os.Getuid(), os.Getpid())
	}
}

func TestParseStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		data      string
		truncated bool
		wantRUID  string
		wantEUID  string
		wantDead  bool
		wantOK    bool
	}{
		"running": {
			data:     "Name:\tanchord\nState:\tS (sleeping)\nPid:\t42\nUid:\t997\t998\t998\t998\n",
			wantRUID: "997", wantEUID: "998", wantOK: true,
		},
		"zombie": {
			data:     "State:\tZ (zombie)\nUid:\t997\t997\t997\t997\n",
			wantRUID: "997", wantEUID: "997", wantDead: true, wantOK: true,
		},
		"dead": {
			data:     "State:\tX (dead)\nUid:\t997\t997\t997\t997\n",
			wantRUID: "997", wantEUID: "997", wantDead: true, wantOK: true,
		},
		"truncated Uid line": {
			data:      "State:\tS (sleeping)\nUid:\t997\t99",
			truncated: true,
			wantOK:    false,
		},
		"untruncated without trailing newline": {
			data:     "State:\tS (sleeping)\nUid:\t997\t998",
			wantRUID: "997", wantEUID: "998", wantOK: true,
		},
		"missing Uid line": {
			data:   "State:\tS (sleeping)\nPid:\t42\n",
			wantOK: false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			ruid, euid, dead, ok := parseStatus([]byte(tc.data), tc.truncated)
			if ok != tc.wantOK || dead != tc.wantDead || string(ruid) != tc.wantRUID || string(euid) != tc.wantEUID {
				t.Errorf("parseStatus = (%q, %q, %v, %v), want (%q, %q, %v, %v)",
					ruid, euid, dead, ok, tc.wantRUID, tc.wantEUID, tc.wantDead, tc.wantOK)
			}
		})
	}
}
