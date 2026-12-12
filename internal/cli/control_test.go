package cli

import (
	"context"
	"encoding/json"
	"maps"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// installedService is a registered boot service, which changes nothing it is asked to.
type installedService struct{ noService }

func (installedService) Installed() (bool, error) { return true, nil }

// fixedTermDoc is alphaDoc with no renewal fields: what an issuer that does not renew writes.
var fixedTermDoc = strings.NewReplacer(
	`"renewalUrl": "https://api.veilnet.com.au/ghosts/alpha/renew",`, "",
	`"renewalAuth": "anchor-id",`, "").Replace(alphaDoc)

// TestStatusAnswersTheContractFields: the channel's status answers what an app reads, by the
// names docs/control.md gives them -- whether the service is installed and what it runs is up,
// the mode, the exit, the anchor, its taints, when its credential expires and how it is renewed,
// and who installed the configuration -- read from the configuration, the credential, the state
// and the readiness marker, and leaves out what there is none of. Asked for the report, it
// answers what root's conflux status prints, and its exit.
func TestStatusAnswersTheContractFields(t *testing.T) {
	expiry := time.Date(2126, 9, 13, 4, 12, 0, 0, time.UTC)
	tried := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	wintun := map[bool]any{true: control.WintunMissing}[runtime.GOOS == "windows"]

	for name, tc := range map[string]struct {
		configured bool
		doc        string
		state      *config.State
		ready      bool
		want       map[string]any
	}{
		"running, renewing": {
			configured: true, doc: alphaDoc, ready: true,
			state: &config.State{AnchorID: "anchorabc", NotAfter: expiry},
			want: map[string]any{
				"installed": true, "running": true, "mode": "tun", "exit": true, "anchorId": "anchorabc",
				"taint": "t1,t2", "credentialExpiry": "2126-09-13T04:12:00Z", "renewal": "ok",
				"installedBy": "admin", "wintun": wintun,
			},
		},
		"stopped, a renewal failing": {
			configured: true, doc: alphaDoc,
			state: &config.State{AnchorID: "anchorabc", NotAfter: expiry, LastRenewalError: "no route", LastRenewalTry: tried},
			want: map[string]any{
				"installed": true, "running": false, "mode": "tun", "exit": true, "anchorId": "anchorabc",
				"taint": "t1,t2", "credentialExpiry": "2126-09-13T04:12:00Z", "renewal": "failing",
				"renewalFailingSince": "2026-12-10T08:00:00Z", "installedBy": "admin", "wintun": wintun,
			},
		},
		"a fixed-term credential, never started": {
			configured: true, doc: fixedTermDoc,
			want: map[string]any{
				"installed": true, "running": false, "mode": "tun", "exit": true, "taint": "t1,t2",
				"credentialExpiry": "2126-09-13T04:12:00Z", "renewal": "fixed-term", "installedBy": "admin",
				"wintun": wintun,
			},
		},
		"nothing configured": {
			want: map[string]any{"installed": true, "running": false, "exit": false},
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := pathstest.Root(t)
			withServices(t, installedService{})

			if tc.configured {
				cfg := &config.Config{Mode: config.ModeTUN, UseExit: true, Taints: []string{"t1", "t2"}}
				if err := config.Save(d, cfg); err != nil {
					t.Fatal(err)
				}
			}

			if tc.doc != "" {
				holdCredential(t, d, tc.doc)
			}

			if tc.state != nil {
				if err := config.SaveState(d, tc.state); err != nil {
					t.Fatal(err)
				}
			}

			if tc.ready {
				if err := daemon.MarkReady(d, "anchorabc"); err != nil {
					t.Fatal(err)
				}
			}

			for k, v := range tc.want {
				if v == nil {
					delete(tc.want, k)
				}
			}

			a := controlHandler{d: d}.Status(t.Context(), false)
			if !a.OK || a.Report != "" {
				t.Fatalf("status answered %+v", a)
			}

			if got := fieldsOf(t, a.Status); !maps.Equal(got, tc.want) {
				t.Errorf("status answered\n  %v\nwant\n  %v", got, tc.want)
			}
		})
	}

	t.Run("report", func(t *testing.T) {
		d := pathstest.Root(t)
		withServices(t, installedService{})

		was := statusReport
		statusReport = func(context.Context) (string, int) { return "conflux status, as root prints it\n", ExitNoConfig }

		t.Cleanup(func() { statusReport = was })

		a := controlHandler{d: d}.Status(t.Context(), true)
		if !a.OK || a.Report != "conflux status, as root prints it\n" || a.ReportExit != ExitNoConfig {
			t.Errorf("status asked for its report answered %+v", a)
		}
	})
}

// fieldsOf is st as the channel sends it, each field by its name.
func fieldsOf(t *testing.T, st *control.Status) map[string]any {
	t.Helper()

	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}

	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}

	return fields
}
