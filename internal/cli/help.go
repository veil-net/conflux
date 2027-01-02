package cli

import (
	"context"
	"os"
	"slices"

	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
	"github.com/veil-net/conflux/internal/version"
)

const overview = `Usage: conflux <command> [flags]

Manage this machine's VeilNet overlay connection, boot service, and certificates.
`

const nodeCommands = `Node & Realm Commands:
  peers           List peers that can exchange data with this node
  nodes           List all known anchors (including non-data peers)
  routes          Show overlay routing table
  events          Stream node events
  metrics         Print runtime metrics
  inventory       Show observed traffic cryptography inventory
  send            Send a message to a peer
  inspect         Inspect a credential chain
  keygen          Generate an identity key
  block           Block a peer in the realm (requires block capability)
  unblock         Unblock a peer in the realm (requires block capability)
  blocks          List active realm blocks
  refusals        Show recent connection refusals (while flows are exported)
  taints          Inspect or update a peer's realm taints (requires taint capability)
  subnets         Inspect or update a peer's realm subnets (requires subnets capability)
  telemetry       Query telemetry from a peer in the realm (requires telemetry or data capability)
  kill-flows      Terminate active L4 flows on a peer (requires policy capability)
  rekey           Force ML-KEM session rotation on a peer (requires policy capability)
  snapshot        Pull a live forensic snapshot from a peer (requires telemetry capability)
  policy-rules    List, publish, or delete L3/L4 policy rules (requires policy capability)
  rate-limits     List, publish, or delete per-identity L3 rate limits (requires policy capability)
  residency       List, publish, or delete path-residency policies (requires policy capability)
  canary          List, publish, or delete L3/L4 canary decoys (requires defense capability)
  active-defense  List, publish, or delete TTL-bounded active defenses (requires defense capability)
  host-defense    Manage host/underlay active-defense decoys
  crypto-gate     List, publish, or delete inline cryptographic policy gates (requires policy capability)
  dns             List, publish, or delete split-DNS zones, names, and sinkholes (requires policy; defense for canary)
  data            Manage the decentralized PQC RAID data node and objects
  data-acl        List, publish, or delete data-node bucket ACL rules (requires data or policy capability)
  data-freeze     List, publish, or delete data-node WORM/decoy-bucket freezes (requires data or policy capability)
  forward         Manage local-to-overlay TCP port forwards
  quarantine      Soft-quarantine a peer (control plane stays up) (requires policy capability)
  unquarantine    Lift a soft quarantine on a peer (requires policy capability)
  quarantines     List active soft quarantines
  jit             Grant time-bounded JIT access on a peer (requires policy capability)
  revoke-jit      Revoke an active JIT grant on a peer (requires policy capability)
  jits            List active JIT grants

Run 'conflux help <command>' or 'conflux <command> -h' for command flags and details.
`

// runHelp prints conflux's command overview, or a specific command's usage when one is named.
// `conflux help COMMAND` prints that command's own usage (passing through transparently for
// node and realm commands). `help` and `status` have no separate flag usage and print the
// overview; a leading "--" is skipped (`help -- up` prints up's usage).
func runHelp(ctx context.Context, args []string) int {
	args = afterDashes(args)

	if len(args) > 0 && !helpFlag(args[0]) {
		if replacement, refused := anchorLifecycleVerbs[args[0]]; refused {
			return refuseLifecycle(args[0], replacement)
		}

		v, ours := verbs()[args[0]]

		switch {
		case !ours:
			return anchorctlAside(paths.Default(), []string{args[0], "-h"}, os.Environ())
		case args[0] == "anchorctl":
			return anchorctlAside(paths.Default(), []string{"-h"}, os.Environ())
		case args[0] != "help" && args[0] != "status":
			return v.run(ctx, []string{"-h"})
		}
	}

	ui.Printf("%s\n", overview)
	ui.Println("Commands:")

	all := verbs()

	names := make([]string, 0, len(all))
	for name, v := range all {
		if !v.hidden {
			names = append(names, name)
		}
	}

	slices.Sort(names)

	for _, name := range names {
		ui.Printf("  %-10s %s\n", name, all[name].summary)
	}

	ui.Printf("\n%s", nodeCommands)

	return ExitOK
}

// devBuild starts the line `conflux version` gives a dev build, which `conflux update` reads off
// the installed conflux, to ask before it puts the release in its place.
const devBuild = "dev build:"

// runVersion reports conflux and the embedded component digests.
func runVersion(_ context.Context, args []string) int {
	fs := verbFlags("version", "Usage: conflux version\n\n"+
		"Print conflux version, commit, FIPS 140-3 mode, and embedded component digests.\n")

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	ui.Println(version.String())

	if version.Dev() {
		ui.Println(devBuild + " anchor's dev-latest, pinned to the dev tree")
	}

	ui.Println("fips140 " + version.FIPS())
	ui.Println(version.Anchor())

	return ExitOK
}
