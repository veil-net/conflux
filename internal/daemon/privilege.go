package daemon

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
)

// Who anchord runs as.
//
// The rule: anchord gives up root, or a capability, wherever doing so costs no operation
// and no function, and keeps whatever this host and this configuration need. So it runs
// as the installation's own unprivileged account -- with exactly the Linux capabilities
// its mode needs, and on Linux in userspace mode with no_new_privs as well -- unless the
// platform, the host or the supervisor needs it to be root, and then `conflux status`
// says why.
//
// decide is the whole table, and pure: the host's answers arrive as hostFacts, so every
// combination is a test. What the supervisor itself can give -- the account, the
// capabilities it holds, a binary that runs as that account at all -- is settled after,
// in grant, and only ever takes privilege back to what the supervisor has.

// Privilege is what one anchord was started with, recorded in the root's anchord.priv
// (paths.PrivilegeFile) for `conflux status` and for the supervisor that starts the next one.
type Privilege struct {
	// Account is true for the installation's unprivileged account, and false for the
	// supervisor's own identity: root, SYSTEM, or whoever ran a supervisor that is
	// neither.
	Account bool `json:"account"`

	// As names who that is, for a person.
	As string `json:"as,omitempty"`

	UID int `json:"uid,omitempty"`
	GID int `json:"gid,omitempty"`

	// Groups are supplementary groups beyond the account's own: a device's, so anchord
	// can open it.
	Groups []int `json:"groups,omitempty"`

	// Caps are the Linux capabilities the account is given, by name.
	Caps []string `json:"caps,omitempty"`

	// NoNewPrivs is set where anchord runs nothing, so nothing it runs can gain what it
	// was not given. decide alone sets it, and only for the account.
	NoNewPrivs bool `json:"noNewPrivs,omitempty"`

	// BPF is how the account reads the BPF devices on macOS, for the observer: BPFOwn where
	// the supervisor gives the account's own group read access to them before anchord starts,
	// BPFGroup where a group of the host's already has it and is among Groups, and "" where
	// the account does not observe, or every account may read them already.
	BPF string `json:"bpf,omitempty"`

	// Why says why anchord keeps what it keeps: root, or each capability.
	Why string `json:"why,omitempty"`

	// Dir is the anchor directory it was given, which is the account's or root's.
	Dir string `json:"dir,omitempty"`

	// reasons says what each capability is for, which Why is made from.
	reasons map[string]string
}

// How the account reads the BPF devices; see Privilege.BPF.
const (
	BPFOwn   = "own"
	BPFGroup = "group"
)

// The capabilities anchord is ever given, by name and by number.
const (
	capNetBindService = "CAP_NET_BIND_SERVICE"
	capNetAdmin       = "CAP_NET_ADMIN"
	capNetRaw         = "CAP_NET_RAW"
)

// bufferFloor is the net.core.rmem_max and wmem_max under which quic-go cannot size its
// UDP buffers without CAP_NET_ADMIN.
//
// quic-go asks for 7 MiB (sys_conn_buffers_nonopenbsd.go, desiredBufferSize), and the
// kernel doubles what it is asked for up to twice the limit, so half that is enough. Below
// it quic-go falls back to SO_RCVBUFFORCE and SO_SNDBUFFORCE, which need CAP_NET_ADMIN,
// and without them it runs on the system's default buffers -- slower on any fast path.
const bufferFloor = 7 << 20 / 2

// hostFacts is what decide needs to know about the host, gathered by probeHost.
type hostFacts struct {
	// firewalld is running: it takes changes only from root, over D-Bus.
	firewalld bool

	// legacy names an installed iptables or ip6tables on the legacy backend, which needs
	// root for its lock in /run and raw sockets. "" when none is.
	legacy string

	// ambient is whether the kernel has an ambient capability set at all (4.3 and later):
	// without one no capability reaches a process that is not root.
	ambient bool

	// tun is /dev/net/tun, or nil where there is none.
	tun *fileFacts

	// rmemMax and wmemMax are net.core's, or 0 when unread.
	rmemMax, wmemMax int

	// unprivilegedPort is net.ipv4.ip_unprivileged_port_start on Linux: 1024 unless set.
	unprivilegedPort int

	// reservedHigh is net.inet.ip.portrange.reservedhigh on FreeBSD: 1023 unless set.
	reservedHigh int

	// device is the uplink's device, or nil where there is none or it is not there yet.
	device *fileFacts

	// bpf is the first BPF device on macOS, asked only where the configuration observes:
	// who may read it, which is the account's group only once the supervisor has given it
	// that, or a group of the host's that already has it. nil where there is none.
	bpf *fileFacts

	// bpfOwn is the account's own group, which a device has only because the supervisor
	// gave it that, and so is no group of the host's; -1 where there is no account yet.
	bpfOwn int
}

// fileFacts is who may open a device.
type fileFacts struct {
	path string
	gid  int
	mode fs.FileMode
}

// decide is who anchord runs as with this configuration on this host: as the account,
// with what and why, or as the supervisor and why. port is the UDP port anchor binds,
// 0 for one the kernel picks or none.
func decide(goos string, cfg *config.Config, port int, h hostFacts) Privilege {
	tun := cfg.NeedsTUN()

	// What the configuration runs: an anchor, in any shape, a seed's or datanode's included, and
	// the observer, beside one or alone. Observing alone, the anchor's settings are kept for the
	// next up, proxy, seed or datanode, and grant nothing now: no port is bound and no uplink
	// opened.
	anchor := cfg.Anchor()
	observe := cfg.Observer != nil

	p := Privilege{Account: true, reasons: map[string]string{}}

	grant := func(cap, reason string) {
		if !slices.Contains(p.Caps, cap) {
			p.Caps = append(p.Caps, cap)
		}

		if r := p.reasons[cap]; r != "" {
			reason = r + ", and " + reason
		}

		p.reasons[cap] = reason
	}

	if tun {
		switch goos {
		case "darwin":
			return asSupervisor("only root can open a utun on macOS")
		case "freebsd", "openbsd":
			return asSupervisor("only root can open a tun on " + goos)
		case "windows":
			return asSupervisor("wintun takes an adapter only from SYSTEM")
		case "linux":
			switch {
			case h.firewalld:
				return asSupervisor("firewalld takes changes only from root, and anchord lets its port in through it")
			case h.legacy != "":
				return asSupervisor(h.legacy + " is on the legacy backend, which only root can change")
			case !h.ambient:
				return asSupervisor("this kernel cannot give a capability to a process that is not root")
			}

			if h.tun != nil {
				gid, ok := opens(h.tun)
				if !ok {
					return asSupervisor(h.tun.path + " opens only for root")
				}

				p.Groups = appendGroup(p.Groups, gid)
			}

			grant(capNetAdmin, "for its interface")
		}
	}

	// Check every distinct port this anchor binds against the platform's privileged-port
	// threshold: its UDP listen port, its stream fallback TCP listen port (FallbackListenPort),
	// its DNS listen port (DNSListenPort), and its S3 listen port (S3ListenPort).
	var bindPorts []int
	if port > 0 {
		bindPorts = append(bindPorts, port)
	}

	if fbPort := FallbackListenPort(cfg); fbPort > 0 && !slices.Contains(bindPorts, fbPort) {
		bindPorts = append(bindPorts, fbPort)
	}

	if dnsPort := DNSListenPort(cfg); dnsPort > 0 && !slices.Contains(bindPorts, dnsPort) {
		bindPorts = append(bindPorts, dnsPort)
	}

	if s3Port := S3ListenPort(cfg); s3Port > 0 && !slices.Contains(bindPorts, s3Port) {
		bindPorts = append(bindPorts, s3Port)
	}

	for _, lp := range bindPorts {
		switch goos {
		case "linux":
			if lp < h.unprivilegedPort {
				if !h.ambient {
					return asSupervisor(fmt.Sprintf("port %d is root's, and this kernel cannot give a capability to a "+
						"process that is not root", lp))
				}

				grant(capNetBindService, "for port "+strconv.Itoa(lp))
			}
		case "freebsd":
			if lp <= h.reservedHigh {
				return asSupervisor(fmt.Sprintf("port %d is reserved for root (net.inet.ip.portrange.reservedhigh is %d)",
					lp, h.reservedHigh))
			}
		case "openbsd":
			if lp < 1024 {
				return asSupervisor(fmt.Sprintf("port %d is reserved for root on OpenBSD", lp))
			}
		}
	}

	if anchor && cfg.Uplink != "" && h.device != nil {
		gid, ok := opens(h.device)
		if !ok {
			return asSupervisor(h.device.path + " opens only for root")
		}

		p.Groups = appendGroup(p.Groups, gid)
	}

	// The kernel's buffers are sized by the anchor's one socket, which an uplink does not
	// bind. With a TUN, CAP_NET_ADMIN is there already.
	if goos == "linux" && anchor && !tun && cfg.Uplink == "" && (h.rmemMax < bufferFloor || h.wmemMax < bufferFloor) {
		if !h.ambient {
			return asSupervisor("quic-go needs CAP_NET_ADMIN for its UDP buffers, and this kernel cannot give a " +
				"capability to a process that is not root")
		}

		grant(capNetAdmin, fmt.Sprintf("to size its UDP buffers: net.core.rmem_max and wmem_max at %d or more "+
			"remove the need", bufferFloor))
	}

	// The observer reads a copy of everything the host's interfaces carry, the start of each
	// flow whole, and that copy is its whole privilege. It carries nothing and sends nothing.
	// A TUN's anchord on macOS is root already, and on Windows SYSTEM; LOCAL SERVICE, which
	// the rest run as there, may start the trace session the capture is.
	if observe {
		switch goos {
		case "linux":
			// A packet socket on every interface, with nothing promiscuous: CAP_NET_RAW alone.
			if !h.ambient {
				return asSupervisor("the observer captures with CAP_NET_RAW, and this kernel cannot give a " +
					"capability to a process that is not root")
			}

			grant(capNetRaw, "to copy what the host's interfaces carry, for the observer")
		case "darwin":
			// Only root may read a BPF device until somebody gives a group that. A group
			// of the host's that has it already -- Wireshark's access_bpf, which ChmodBPF
			// sets at every boot -- is used as it is, and devices every account may read
			// need nothing; either way the devices are left alone. Otherwise the
			// supervisor, which is root, gives the account's own group. (A TUN's anchord
			// here is root, and was settled above.)
			switch gid, ok := reads(h.bpf); {
			case ok && gid < 0:
			case ok && gid > 0 && gid != h.bpfOwn:
				p.Groups = appendGroup(p.Groups, gid)
				p.BPF = BPFGroup
			default:
				p.BPF = BPFOwn
			}
		}
	}

	// Userspace mode, and observing, run no command at all, so nothing is lost by refusing
	// them any gain; a TUN's runs nft and iptables, whose SELinux transitions no_new_privs
	// would block.
	p.NoNewPrivs = goos == "linux" && !tun
	p.explain()

	return p
}

// keepCaps leaves only the capabilities keep says may stay, and says why for those.
func (p *Privilege) keepCaps(keep func(string) bool) {
	p.Caps = slices.DeleteFunc(p.Caps, func(c string) bool { return !keep(c) })
	p.explain()
}

// explain makes Why from what each capability is for, and from the BPF devices' access.
func (p *Privilege) explain() {
	why := make([]string, 0, len(p.Caps)+1)

	for _, c := range p.Caps {
		why = append(why, c+" "+p.reasons[c])
	}

	if p.BPF != "" {
		why = append(why, "read access to /dev/bpf*, for the observer")
	}

	p.Why = strings.Join(why, "; ")
}

// asSupervisor is p given up: anchord runs as the supervisor does, and why.
func asSupervisor(why string) Privilege { return Privilege{Why: why} }

// opens reports whether the account can open a device read-write, and the group to add
// it to when only that group can: every account may, or the device's group may and it is
// not root's.
func opens(f *fileFacts) (gid int, ok bool) {
	switch perm := f.mode.Perm(); {
	case perm&0o006 == 0o006:
		return -1, true
	case perm&0o060 == 0o060 && f.gid != 0:
		return f.gid, true
	}

	return 0, false
}

// reads reports whether the account can read a BPF device, and through which group: the
// device's, where that may read and is not root's or wheel's. Read alone, which is all a
// capture needs and what ChmodBPF gives.
func reads(f *fileFacts) (gid int, ok bool) {
	if f == nil {
		return 0, false
	}

	switch perm := f.mode.Perm(); {
	case perm&0o004 != 0:
		return -1, true
	case perm&0o040 != 0 && f.gid != 0:
		return f.gid, true
	}

	return 0, false
}

func appendGroup(groups []int, gid int) []int {
	if gid < 0 || slices.Contains(groups, gid) {
		return groups
	}

	return append(groups, gid)
}

// ListenPort is the port anchor binds: conflux.json's, the manifest's where that names
// none, and none over an uplink or with no anchor to bind it.
func ListenPort(cfg *config.Config, manifestPort int) int {
	switch {
	case !cfg.Anchor(), cfg.Uplink != "":
		return 0
	case cfg.Port != 0:
		return int(cfg.Port)
	}

	return manifestPort
}

// FallbackListenPort is the TCP port the stream-fallback listener binds, or 0
// when no anchor runs, an uplink is configured, or no fallback listener is set.
func FallbackListenPort(cfg *config.Config) int {
	if !cfg.Anchor() || cfg.Uplink != "" {
		return 0
	}

	return config.FallbackListenPort(cfg.FallbackListen)
}

// DNSListenPort is the UDP port the local DNS stub binds, or 0 when unset or not serving.
func DNSListenPort(cfg *config.Config) int {
	served := cfg.Served()
	if !served.Anchor() {
		return 0
	}

	return config.DNSListenPort(served.DNSListen)
}

// S3ListenPort is the host TCP port the DataNode S3 gateway binds, or 0 when disabled or
// unset. For overlay:<port>, returns the port only in TUN mode (where the host kernel owns
// the overlay address); in userspace mode it returns 0 because Anchor's netstack binds it.
func S3ListenPort(cfg *config.Config) int {
	if !cfg.DataEnabled() || cfg.Data == nil {
		return 0
	}

	overlayPort, ap, err := config.ValidateS3Listen(cfg.Data.S3Listen)
	if err != nil {
		return 0
	}

	if overlayPort > 0 {
		if cfg.NeedsTUN() {
			return int(overlayPort)
		}

		return 0
	}

	if ap.IsValid() {
		return int(ap.Port())
	}

	return 0
}

// String is the privilege as `conflux status` prints it.
func (p Privilege) String() string {
	who := p.As
	if who == "" {
		who = "the supervisor's account"
	}

	switch {
	case p.Account && p.Why == "":
		return who + ", with no privilege"
	case p.Account:
		return who + ", with " + p.Why
	case p.Why != "":
		return who + " — " + p.Why
	}

	return who
}

// recordPrivilege writes down what the anchord just started was given.
func recordPrivilege(d paths.Dirs, p Privilege) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}

	return config.WriteFileAtomic(d.PrivilegeFile(), append(b, '\n'), 0o600)
}

// RecordedPrivilege is what the last anchord this root started was given, or false when
// no record says. A directory the record names that is not one of the two anchor
// directories is read as none: the next start copies from it, and status reads an order
// in it.
func RecordedPrivilege(d paths.Dirs) (Privilege, bool) {
	var p Privilege

	b, err := os.ReadFile(d.PrivilegeFile())
	if err != nil || json.Unmarshal(b, &p) != nil {
		return Privilege{}, false
	}

	if p.Dir != d.AnchorDir() && p.Dir != d.RootAnchorDir() {
		p.Dir = ""
	}

	return p, true
}

// ActiveAnchorDir is the anchor directory the last anchord started was given, and where
// one is not recorded, whichever of the two exists, the account's first.
func ActiveAnchorDir(d paths.Dirs) string {
	if p, ok := RecordedPrivilege(d); ok && p.Dir != "" {
		return p.Dir
	}

	if _, err := os.Lstat(d.AnchorDir()); err == nil {
		return d.AnchorDir()
	}

	return d.RootAnchorDir()
}

// ActiveDataDir returns the active DataNode storage directory: custom cfg.Data.Dir if set,
// else d.DataDir() or d.RootDataDir() according to RecordedPrivilege (falling back to
// d.DataDir() when it exists, else d.RootDataDir()).
func ActiveDataDir(d paths.Dirs, cfg *config.Config) string {
	if cfg != nil && cfg.Data != nil && cfg.Data.Dir != "" {
		return cfg.Data.Dir
	}

	if p, ok := RecordedPrivilege(d); ok {
		if p.Account {
			return d.DataDir()
		}

		return d.RootDataDir()
	}

	if _, err := os.Lstat(d.DataDir()); err == nil {
		return d.DataDir()
	}

	return d.RootDataDir()
}

// sameGrant reports whether two decisions start the same anchord: the same identity, the
// same capabilities and groups, the same directory.
func sameGrant(a, b Privilege) bool {
	return a.Account == b.Account && a.UID == b.UID && a.GID == b.GID && a.NoNewPrivs == b.NoNewPrivs &&
		slices.Equal(a.Caps, b.Caps) && slices.Equal(a.Groups, b.Groups) && a.BPF == b.BPF && a.Dir == b.Dir
}
