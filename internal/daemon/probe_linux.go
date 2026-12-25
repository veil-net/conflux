package daemon

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"golang.org/x/sys/unix"
)

// unprivilegedPortStart reads the kernel's unprivileged port threshold from path when
// cfg needs a host port, falling back to 1024 otherwise.
func unprivilegedPortStart(cfg *config.Config, path string) int {
	if cfg.Anchor() && (cfg.Uplink == "" || S3ListenPort(cfg) > 0 || DNSListenPort(cfg) > 0) {
		if n, ok := sysctlInt(path); ok && n >= 0 {
			return n
		}
	}

	return 1024
}

// probeHost answers decide's questions about this host. The firewall's are asked only for
// a TUN, which is the only mode that changes one; each is a command anchor itself runs,
// asked the way anchor asks it.
func probeHost(ctx context.Context, cfg *config.Config) hostFacts {
	h := hostFacts{
		ambient:          ambientSupported(),
		unprivilegedPort: unprivilegedPortStart(cfg, "/proc/sys/net/ipv4/ip_unprivileged_port_start"),
	}

	if cfg.Anchor() {
		if cfg.Uplink != "" {
			h.device = deviceFacts(cfg.Uplink)
		} else if !cfg.NeedsTUN() {
			h.rmemMax, _ = sysctlInt("/proc/sys/net/core/rmem_max")
			h.wmemMax, _ = sysctlInt("/proc/sys/net/core/wmem_max")
		}
	}

	if !cfg.NeedsTUN() {
		return h
	}

	h.firewalld = firewalldRuns(ctx)
	if h.firewalld {
		return h
	}

	h.tun = fileAt("/dev/net/tun")

	for _, tool := range []string{"iptables", "ip6tables"} {
		switch backend := iptablesBackend(ctx, tool); backend {
		case "", "nf_tables":
		default:
			h.legacy = tool

			return h
		}
	}

	return h
}

// firewalldRuns is anchor's own test (hostsetup.firewalldRuns): firewall-cmd installed,
// and saying it is running.
func firewalldRuns(ctx context.Context) bool {
	if _, err := exec.LookPath("firewall-cmd"); err != nil {
		return false
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	return exec.CommandContext(ctx, "firewall-cmd", "--state").Run() == nil
}

// iptablesBackend is "nf_tables" or "legacy" for an installed tool, and "" for one that
// is not. A version too old to name its backend is legacy, which is all there was.
func iptablesBackend(ctx context.Context, tool string) string {
	if _, err := exec.LookPath(tool); err != nil {
		return ""
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, tool, "--version").Output()
	if err != nil {
		return ""
	}

	if strings.Contains(string(out), "nf_tables") {
		return "nf_tables"
	}

	return "legacy"
}

// ambientSupported is whether this kernel has an ambient capability set: one without
// refuses the question itself.
func ambientSupported() bool {
	_, err := unix.PrctlRetInt(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_IS_SET, unix.CAP_NET_ADMIN, 0, 0)

	return err == nil
}

func sysctlInt(path string) (int, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}

	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0, false
	}

	return n, true
}
