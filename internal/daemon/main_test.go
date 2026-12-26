package daemon

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// fakeAnchorctlEnv and fakeAnchordEnv turn this test binary into a stand-in anchorctl
// or anchord, so the paths that fork one are exercised with the fork in them and
// without a real daemon behind it. fakeAnchordEnv is "1" for a daemon that dies at
// once, and "serve" for one that runs until it is signalled. fakeAnchorctlLogEnv,
// when set, names a file the stand-in anchorctl appends each command it ran to,
// fakeAnchorctlFailEnv a command it refuses, fakeAnchorctlRefuseEnv one it refuses for good, as
// anchorctl refuses an argument vector, with exit 2, and fakeAnchorctlStatusEnv what its
// status says: "running", or "none" for a daemon holding no anchor, which refuses a renewal
// as anchord does one with no anchor to install it on. fakeAnchorctlObserverEnv
// is the observer's row in it -- "running", "stopped", "failed", or none at all; stopped, it
// refuses a renewal as anchord does one with no observer running to install it on -- and
// fakeAnchorctlCaptureEnv set makes `observe -start` refuse as a host that will not let the
// daemon capture does. fakeAnchorctlRenewedEnv names a file `renew` writes the chain it was
// handed on stdin to, and fakeAnchorctlStartSaysEnv is what anchord refuses a start with.
const (
	fakeAnchorctlEnv             = "CONFLUX_TEST_FAKE_ANCHORCTL"
	fakeAnchorctlLogEnv          = "CONFLUX_TEST_FAKE_ANCHORCTL_LOG"
	fakeAnchorctlFailEnv         = "CONFLUX_TEST_FAKE_ANCHORCTL_FAIL"
	fakeAnchorctlRefuseEnv       = "CONFLUX_TEST_FAKE_ANCHORCTL_REFUSE"
	fakeAnchorctlStatusEnv       = "CONFLUX_TEST_FAKE_ANCHORCTL_STATUS"
	fakeAnchorctlObserverEnv     = "CONFLUX_TEST_FAKE_ANCHORCTL_OBSERVER"
	fakeAnchorctlCaptureEnv      = "CONFLUX_TEST_FAKE_ANCHORCTL_NO_CAPTURE"
	fakeAnchorctlRenewedEnv      = "CONFLUX_TEST_FAKE_ANCHORCTL_RENEWED"
	fakeAnchorctlStartedEnv      = "CONFLUX_TEST_FAKE_ANCHORCTL_STARTED"
	fakeAnchorctlObservedEnv     = "CONFLUX_TEST_FAKE_ANCHORCTL_OBSERVED"
	fakeAnchorctlCredEnv         = "CONFLUX_TEST_FAKE_ANCHORCTL_OBSERVER_CRED"
	fakeAnchorctlByIDEnv         = "CONFLUX_TEST_FAKE_ANCHORCTL_ID_BY_IDENTITY"
	fakeAnchorctlStartSaysEnv    = "CONFLUX_TEST_FAKE_ANCHORCTL_START_SAYS"
	fakeAnchorctlWorksUntilEnv   = "CONFLUX_TEST_FAKE_ANCHORCTL_WORKS_UNTIL"
	fakeAnchorctlEventsEnv       = "CONFLUX_TEST_FAKE_ANCHORCTL_EVENTS"
	fakeAnchorctlEventsFileEnv   = "CONFLUX_TEST_FAKE_ANCHORCTL_EVENTS_FILE"
	fakeAnchorctlEventsSignalEnv = "CONFLUX_TEST_FAKE_ANCHORCTL_EVENTS_SIGNAL"
	fakeAnchorctlDataEnv         = "CONFLUX_TEST_FAKE_ANCHORCTL_DATA"
	fakeAnchordEnv               = "CONFLUX_TEST_FAKE_ANCHORD"
	fakeAnchordListenEnv         = "CONFLUX_TEST_FAKE_ANCHORD_LISTEN"
)

func TestMain(m *testing.M) {
	// The two are told apart by argv as well as by the environment, since a stand-in
	// anchord inherits whatever the test set for anchorctl: anchord is always started
	// -socket first, and anchorctl with a command.
	switch daemon := len(os.Args) > 1 && os.Args[1] == "-socket"; {
	case len(os.Args) > 2 && os.Args[1] == ephemeralRunnerArg:
		os.Exit(ephemeralRunner(os.Args[2]))
	case daemon && os.Getenv(fakeAnchordEnv) == "1":
		os.Exit(fakeAnchord())
	case daemon && os.Getenv(fakeAnchordEnv) == "serve":
		os.Exit(fakeServingAnchord())
	case os.Getenv(fakeAnchorctlEnv) == "1":
		os.Exit(fakeAnchorctl(os.Args[1:]))
	}

	// Every conflux path in a directory of the run's own, so a test that does not root its own
	// reaches nothing of the machine's .conflux.
	pathstest.Main(m)
}

// fakeMetrics is the head of what `anchorctl metrics` printed on a live alpha node.
const fakeMetrics = `anchor_connections                                    1
anchor_frames_flooded_total                           0
anchor_gate_dropped_total{reason=not_quic}            0
anchor_handshakes_total                               1
anchor_lan_groups_joined_total                        1
anchor_lan_probes_refused_total{reason=credential}    0
anchor_overlay_mtu_bytes                              65510
anchor_peers_known                                    1
anchor_resource_held{kind=conns}                      1
anchor_rtt_seconds                                    n=4 mean=0.00214123575 min=0.001294105 max=0.002989687
`

// identityOf is the identity in the manifest env, or "unreadable".
func identityOf(env []byte) string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(env)))
	if err != nil {
		return "unreadable"
	}

	var doc struct{ Identity string }
	if json.Unmarshal(b, &doc) != nil {
		return "unreadable"
	}

	return doc.Identity
}

// fakeStarted is what `anchorctl start` prints for the anchor it started.
const fakeStarted = `anchor ` + fakeAnchorID + `
  underlay 203.0.113.9:41641
  overlay  fd80:c4b9:99ae:c540:9d81:a45c:141a:1ce5/48
  hardware 5a:f0:a9:da:4e:32
`

// fakeRenewed is what `anchorctl renew` prints for the chain it installed, which works until
// fakeWorksUntil.
const (
	fakeWorksUntil = "2027-01-12T00:00:00Z"
	fakeRenewed    = "renewed in realm 7be1a0c4\n  renew by     " + fakeWorksUntil + "  (in 720h0m0s)\n" +
		"  works until  " + fakeWorksUntil + "\n  cut depth 0  joined to full tree\n"
)

func fakeAnchorctl(args []string) int {
	if len(args) == 0 {
		return 2
	}

	if log := os.Getenv(fakeAnchorctlLogEnv); log != "" {
		if f, err := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintln(f, args[0])
			f.Close()
		}
	}

	switch args[0] {
	case os.Getenv(fakeAnchorctlFailEnv):
		fmt.Fprintln(os.Stderr, "refused")

		return 1
	case os.Getenv(fakeAnchorctlRefuseEnv):
		fmt.Fprintln(os.Stderr, "anchorctl: flag provided but not defined: -refused")

		return 2
	case "metrics":
		fmt.Print(fakeMetrics)
	case "start":
		// The manifest arrives on stdin, as it does for the real one, and is read to the end
		// so the writer never meets a closed pipe.
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)

			return 1
		}

		// fakeAnchorctlStartSaysEnv, set, is anchord's refusal of the start, which anchorctl
		// relays and exits 1 on.
		if says := os.Getenv(fakeAnchorctlStartSaysEnv); says != "" {
			fmt.Fprintln(os.Stderr, says)

			return 1
		}

		if out := os.Getenv(fakeAnchorctlStartedEnv); out != "" {
			_ = os.WriteFile(out, b, 0o600)
		}

		// fakeAnchorctlByIDEnv, set, has the anchor started as "anchor" and its manifest's
		// identity, so a test can tell which identity was started.
		if os.Getenv(fakeAnchorctlByIDEnv) != "" {
			fmt.Printf("anchor anchor%s\n", identityOf(b))

			break
		}

		fmt.Print(fakeStarted)
	case "renew":
		// The chain arrives on stdin, as conflux hands it over: `renew -cred -` and nothing
		// else is the shape conflux renews with. fakeAnchorctlRenewedEnv, set, names a file
		// the chain is written to, for a test to read what the daemon would have been sent.
		if !slices.Equal(args, []string{"renew", "-cred", "-"}) {
			fmt.Fprintf(os.Stderr, "renew %q is not how conflux renews\n", args[1:])

			return 2
		}

		chain, err := io.ReadAll(os.Stdin)
		if err != nil || len(chain) == 0 {
			fmt.Fprintln(os.Stderr, "no credential on stdin")

			return 1
		}

		// A daemon holding no anchor refuses a renewal with REASON_NOT_RUNNING, which
		// anchorctl explains so.
		if os.Getenv(fakeAnchorctlStatusEnv) == "none" {
			fmt.Fprintln(os.Stderr, "anchorctl: no anchor is running\n"+
				"  start one with: anchorctl start -identity FILE -root FILE -cred FILE")

			return 1
		}

		if out := os.Getenv(fakeAnchorctlRenewedEnv); out != "" {
			if err := os.WriteFile(out, chain, 0o600); err != nil {
				return 1
			}
		}

		fmt.Print(fakeRenewed)
	case "stop":
		fmt.Println("ok")
	case "observe":
		return fakeObserve(args[1:])
	case "status":
		switch os.Getenv(fakeAnchorctlStatusEnv) {
		case "running":
			fmt.Println("anchor       " + fakeAnchorID)

			// fakeAnchorctlWorksUntilEnv, set, is the expiry anchor reads in the chain it runs on.
			if until := os.Getenv(fakeAnchorctlWorksUntilEnv); until != "" {
				fmt.Println("  works until  " + until)
			}
		case "none":
			fmt.Println("no anchor is running")
		default:
			return 2
		}

		switch os.Getenv(fakeAnchorctlObserverEnv) {
		case "running":
			fmt.Println("  observer  af_packet, 2 flows held, 32 packets taken")
		case "stopped":
			fmt.Println("  observer  not observing")
		case "failed":
			fmt.Println("  observer  not observing: capture: reading the ring: network is down")
		}
	case "events":
		switch os.Getenv(fakeAnchorctlEventsEnv) {
		case "cred-renewal-due-once":
			fmt.Println("10:40:46  cred-renewal-due      expires soon")
			_ = os.Stdout.Sync()
		case "cred-renewal-due-repeat":
			fmt.Println("10:40:46  cred-renewal-due      expires soon")
			_ = os.Stdout.Sync()
			if sigDir := os.Getenv(fakeAnchorctlEventsSignalEnv); sigDir != "" {
				inFlight := filepath.Join(sigDir, "in-flight")
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					if _, err := os.Stat(inFlight); err == nil {
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				fmt.Println("10:40:46  cred-renewal-due      expires soon")
				_ = os.Stdout.Sync()
				_ = os.WriteFile(filepath.Join(sigDir, "emitted-2"), nil, 0o600)
			} else {
				time.Sleep(50 * time.Millisecond)
				fmt.Println("10:40:46  cred-renewal-due      expires soon")
				_ = os.Stdout.Sync()
			}
		case "file":
			if path := os.Getenv(fakeAnchorctlEventsFileEnv); path != "" {
				var pos int64
				for {
					if data, err := os.ReadFile(path); err == nil && int64(len(data)) > pos {
						chunk := data[pos:]
						if nl := strings.LastIndexByte(string(chunk), '\n'); nl >= 0 {
							_, _ = os.Stdout.Write(chunk[:nl+1])
							_ = os.Stdout.Sync()
							pos += int64(nl + 1)
						}
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
		}
		time.Sleep(30 * time.Second)
	case "data":
		switch {
		case len(args) > 1 && args[1] == "-stop":
			return 0
		case len(args) > 1 && args[1] == "-start":
			if os.Getenv(fakeAnchorctlDataEnv) == "fail" {
				fmt.Fprintln(os.Stderr, "data node start failed")
				return 1
			}
			fmt.Println("running:         true")
			fmt.Println("anchor_attached: true")
			fmt.Println("buckets:         0  objects: 0  shards: 0  active_streams: 0")
			return 0
		default:
			if state := os.Getenv(fakeAnchorctlDataEnv); state == "stopped" || state == "fail" {
				fmt.Println("running:         false")
				fmt.Println("anchor_attached: false")
				return 0
			}
			fmt.Println("running:         true")
			fmt.Println("anchor_attached: true")
			fmt.Println("buckets:         0  objects: 0  shards: 0  active_streams: 0")
			return 0
		}
	default:
		return 2
	}

	return 0
}

// fakeObserve is anchorctl's observe as conflux uses it: -start under the manifest on stdin,
// which is the one shape anchorctl's lockdown build takes a credential in, -cred - renewing it
// from stdin, and -stop. fakeAnchorctlObservedEnv and fakeAnchorctlCredEnv, set, name files
// what arrived on stdin is written to.
func fakeObserve(args []string) int {
	if slices.Equal(args, []string{"-cred", "-"}) {
		chain, err := io.ReadAll(os.Stdin)
		if err != nil || len(chain) == 0 {
			fmt.Fprintln(os.Stderr, "anchorctl: the credential on stdin is empty")

			return 1
		}

		// An observer stopped by hand has no credential to renew: anchord refuses with
		// REASON_NOT_OBSERVING, which anchorctl explains so (anchor's cmd/anchorctl,
		// hintForReason).
		if os.Getenv(fakeAnchorctlObserverEnv) == "stopped" {
			fmt.Fprintln(os.Stderr, "anchorctl: not observing, so there is no credential to renew; "+
				"start the observer with the credential\n"+
				"  observer not running; start with: anchorctl observe -start -identity FILE -root FILE -cred FILE")

			return 1
		}

		if out := os.Getenv(fakeAnchorctlCredEnv); out != "" {
			if err := os.WriteFile(out, chain, 0o600); err != nil {
				return 1
			}
		}

		fmt.Print(fakeObserving)

		return 0
	}

	if len(args) == 0 || args[0] != "-start" {
		fmt.Println("not observing")

		return 0
	}

	if i := slices.Index(args, "-manifest"); i < 0 || i+1 == len(args) || args[i+1] != "-" {
		fmt.Fprintln(os.Stderr, "anchorctl: -identity, -root, -cred: the observer runs as an identity its realm admits: "+
			"it needs one, the realm root it pins and its credential")

		return 2
	}

	env, err := io.ReadAll(os.Stdin)
	if err != nil || len(env) == 0 {
		fmt.Fprintln(os.Stderr, "anchorctl: the manifest on stdin is empty")

		return 1
	}

	if out := os.Getenv(fakeAnchorctlObservedEnv); out != "" {
		if err := os.WriteFile(out, env, 0o600); err != nil {
			return 1
		}
	}

	// What anchorctl says of a host that will not let the daemon capture, on stderr.
	if os.Getenv(fakeAnchorctlCaptureEnv) != "" {
		fmt.Fprintln(os.Stderr, "anchorctl: capture: not permitted: open a packet socket: operation not permitted (it needs CAP_NET_RAW)\n"+
			"  packet capture requires CAP_NET_RAW (Linux), /dev/bpf* read access (macOS), or Administrators / "+
			"Performance Log Users (Windows); grant access and re-run \"anchorctl observe -start\"")

		return 1
	}

	fmt.Print(fakeObserving)

	return 0
}

// fakeObserving is what `anchorctl observe -start` printed on a live anchord: the identity in
// full, which is how a machine that only observes learns the AnchorID it renews by.
const fakeObserving = `observing with  af_packet
  since         0s
  flows         0 held
  packets       0 taken
  overlay       no anchor running
  records       0, in 0 inventory entries
  as            ` + fakeAnchorID + `
  realm         4fh2aq7xkd
  credential    valid until 2027-11-17T00:00:00Z
`

// fakeAnchorID is the anchor the stand-in anchorctl reports running.
const fakeAnchorID = "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq"

// fakeAnchordLastWords is what the stand-in anchord says on its way out, with no
// newline after the last of it: the line a failure report most needs is the one most
// easily lost.
const fakeAnchordLastWords = "control: /run/conflux/anchord/sock is already served by a running daemon"

// anchordFlags is anchord's own flag set (anchor's cmd/anchord/main.go): a stand-in started
// with any other flag refuses it as anchord does, with exit 2.
func anchordFlags() *flag.FlagSet {
	fs := flag.NewFlagSet("anchord", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	for _, name := range []string{"socket", "token-file", "credentials-dir", "config"} {
		fs.String(name, "", "")
	}

	for _, name := range []string{"allow-credentials", "allow-observability", "v"} {
		fs.Bool(name, false, "")
	}

	return fs
}

// refusesItsFlags answers what anchord answers an argument vector it does not take.
func refusesItsFlags() bool {
	if err := anchordFlags().Parse(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "anchord: %v\n", err)

		return true
	}

	return false
}

func fakeAnchord() int {
	if refusesItsFlags() {
		return 2
	}

	fmt.Println("anchord starting")
	fmt.Fprint(os.Stderr, fakeAnchordLastWords)

	return 1
}

// fakeServingAnchord runs until it is asked to stop, and then stops, as anchord does
// on SIGTERM once it has closed its anchor.
func fakeServingAnchord() int {
	if refusesItsFlags() {
		return 2
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	// The socket, where a test asks for one, for the supervisor's readiness probe to find
	// something listening on; what it asks after that goes to the stand-in anchorctl.
	if os.Getenv(fakeAnchordListenEnv) == "" {
		fmt.Println("anchord listening")
		<-stop

		return 0
	}

	if l, err := net.Listen("unix", os.Args[2]); err == nil {
		defer l.Close()

		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}

				c.Close()
			}
		}()
	}

	fmt.Println("anchord listening")
	<-stop

	return 0
}

func fakeCtl(tb testing.TB) *anchorctl.Ctl {
	tb.Helper()
	tb.Setenv(fakeAnchorctlEnv, "1")

	// A race-built binary waits a second at exit for other goroutines to report, and
	// every stand-in is this binary: a second a fork, for a process with one goroutine.
	tb.Setenv("GORACE", "atexit_sleep_ms=0")

	return &anchorctl.Ctl{Bin: os.Args[0], Socket: "unused", Token: "unused"}
}

// dirs roots a test's every path in a short directory of its own, and makes the roots.
func dirs(tb testing.TB) paths.Dirs {
	tb.Helper()

	d := pathstest.ShortRoot(tb)

	// anchord's own, which the supervisor makes afresh before each start and a test that
	// stands in for a daemon writes its socket into.
	if err := os.MkdirAll(d.DaemonRun(), 0o700); err != nil {
		tb.Fatal(err)
	}

	return d
}
