package config

import (
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// base is a configuration that validates, so each case below changes exactly one
// thing and the failure names that thing rather than a missing taint.
func base(mode Mode) *Config {
	c := &Config{Mode: mode, Taints: []string{"office"}}
	switch mode {
	case ModeProxy:
		c.Proxies = []string{"8080=127.0.0.1:3000"}
	case ModeObserve:
		c.Observer = &Observer{}
	case ModeSeed:
		c.Port = 4700
	}

	return c
}

// TestModeRules are anchor's, and only anchor's: a proxy needs userspace, a subnet, an
// exit and an IPv4 work in either mode -- in userspace the anchor forwards from its own
// process -- and the two exits are alternatives. Observing needs the observer and runs no
// anchor, so serves no proxy; it runs beside either shape, and the anchor's other settings
// stay through it, whether or not it exports. A seed is an anchor that serves nothing: no
// proxy, and the settings it does not use kept for the next up or proxy. The port it needs is
// conflux seed's to ask for (TestASeedNeedsAPortThatStays), since its credential may name one.
func TestModeRules(t *testing.T) {
	ip := "10.128.0.7/24"

	for name, tc := range map[string]struct {
		mode Mode
		set  func(*Config)
		ok   bool
		says string
	}{
		"a proxy with an interface":   {ModeTUN, func(c *Config) { c.Proxies = []string{"8080=127.0.0.1:1"} }, false, "userspace"},
		"a subnet in userspace":       {ModeProxy, func(c *Config) { c.Subnets = []string{"10.0.0.0/24"} }, true, ""},
		"a served exit in userspace":  {ModeProxy, func(c *Config) { c.ServeExit = true }, true, ""},
		"a served exit with one":      {ModeTUN, func(c *Config) { c.ServeExit = true }, true, ""},
		"UseExit with an interface":   {ModeTUN, func(c *Config) { c.UseExit = true }, true, ""},
		"UseExit in userspace":        {ModeProxy, func(c *Config) { c.UseExit = true }, true, ""},
		"both exits":                  {ModeTUN, func(c *Config) { c.ServeExit, c.UseExit = true, true }, false, "refuses the pair"},
		"an IPv4 with an interface":   {ModeTUN, func(c *Config) { c.IPv4 = &ip }, true, ""},
		"an IPv4 in userspace":        {ModeProxy, func(c *Config) { c.IPv4 = &ip }, true, ""},
		"a declined IPv4":             {ModeProxy, func(c *Config) { c.IPv4 = new(string) }, true, ""},
		"one overlay port twice":      {ModeProxy, func(c *Config) { c.Proxies = append(c.Proxies, "8080=127.0.0.1:9") }, false, "twice"},
		"one port, two networks":      {ModeProxy, func(c *Config) { c.Proxies = append(c.Proxies, "8080/udp=127.0.0.1:9") }, true, ""},
		"no taints":                   {ModeTUN, func(c *Config) { c.Taints = nil }, true, ""},
		"a subnet with host bits set": {ModeTUN, func(c *Config) { c.Subnets = []string{"192.168.1.7/24"} }, false, "host bits"},
		"a subnet bound to its taint": {ModeTUN, func(c *Config) { c.Subnets = []string{"eth1@office"} }, true, ""},
		"a subnet bound elsewhere":    {ModeTUN, func(c *Config) { c.Subnets = []string{"eth1@lab"} }, false, "not in"},
		"a binding with no taints": {ModeTUN, func(c *Config) {
			c.Taints, c.Subnets = nil, []string{"*@office"}
		}, false, "default compartment"},
		"observing with no observer":    {ModeObserve, func(c *Config) { c.Observer = nil }, false, "needs the observer"},
		"observing, serving a proxy":    {ModeObserve, func(c *Config) { c.Proxies = []string{"8080=127.0.0.1:1"} }, false, "runs none"},
		"observing, nothing exported":   {ModeObserve, func(c *Config) {}, true, ""},
		"observing, settings kept":      {ModeObserve, func(c *Config) { c.IPv4, c.Subnets, c.ServeExit = &ip, []string{"10.0.0.0/24"}, true }, true, ""},
		"observing beside an interface": {ModeTUN, func(c *Config) { c.Observer = &Observer{Loopback: true} }, true, ""},
		"observing beside a proxy":      {ModeProxy, func(c *Config) { c.Observer = &Observer{HideNames: true} }, true, ""},
		"a seed":                        {ModeSeed, func(c *Config) {}, true, ""},
		"a seed serving a proxy":        {ModeSeed, func(c *Config) { c.Proxies = []string{"8080=127.0.0.1:1"} }, false, "serves none"},
		"a seed, settings kept":         {ModeSeed, func(c *Config) { c.IPv4, c.Subnets, c.ServeExit = &ip, []string{"10.0.0.0/24"}, true }, true, ""},
		"a seed with no port":           {ModeSeed, func(c *Config) { c.Port = 0 }, true, ""},
		"a seed on a link":              {ModeSeed, func(c *Config) { c.Port, c.Uplink = 0, "/dev/ttyUSB0" }, true, ""},
		"observing beside a seed":       {ModeSeed, func(c *Config) { c.Observer = &Observer{} }, true, ""},
		"a mode nobody knows":           {"bridge", func(c *Config) {}, false, `want "tun", "proxy", "seed" or "observe"`},
	} {
		t.Run(name, func(t *testing.T) {
			c := base(tc.mode)
			tc.set(c)

			// Where there is no capture, any observer is refused first, whatever else holds.
			if c.Observer != nil && ObserverSupported(runtime.GOOS) != nil {
				tc.ok, tc.says = false, "no capture"
			}

			err := c.Validate()

			switch {
			case tc.ok && err != nil:
				t.Errorf("refused: %v", err)
			case !tc.ok && err == nil:
				t.Error("accepted")
			case !tc.ok && !strings.Contains(err.Error(), tc.says):
				t.Errorf("the error should say %q; it said: %v", tc.says, err)
			}
		})
	}
}

// TestSeedPort: the machines that bootstrap from a seed name its port, so it
// needs one that outlives a restart -- conflux.json's, else the one its credential lists, which
// anchor binds -- unless it rides a link, which binds none; refused, the error names --port.
func TestSeedPort(t *testing.T) {
	for _, tc := range []struct {
		port       uint16
		uplink     string
		listenPort int
		ok         bool
	}{
		{0, "", 0, false},
		{4700, "", 0, true},
		{0, "", 4711, true},
		{0, "/dev/ttyUSB0", 0, true},
	} {
		c := base(ModeSeed)
		c.Port, c.Uplink = tc.port, tc.uplink

		err := c.SeedPort(tc.listenPort)
		if tc.ok != (err == nil) || (err != nil && !strings.Contains(err.Error(), "--port")) {
			t.Errorf("port %d, uplink %q, credential's %d: %v, want ok %v", tc.port, tc.uplink, tc.listenPort, err, tc.ok)
		}
	}
}

// The observer captures where anchor can: the BSDs give it nothing to capture with, and
// a configuration asking for it there is refused before anything starts.
func TestTheObserverIsRefusedWhereThereIsNoCapture(t *testing.T) {
	for goos, ok := range map[string]bool{"linux": true, "darwin": true, "windows": true, "freebsd": false, "openbsd": false} {
		err := ObserverSupported(goos)
		if ok != (err == nil) {
			t.Errorf("%s: %v, want supported %v", goos, err, ok)
		}

		if err != nil && !strings.Contains(err.Error(), "no capture") {
			t.Errorf("%s: %v does not say why", goos, err)
		}
	}
}

// TestValidateRefusesAnAPIThatCannotWork: an apiBaseUrl that no enrolment or renewal could
// be sent to -- no scheme, no host (a port is none), plain http, another scheme -- is refused
// before anything starts, rather than failing every call after it, for ever. Plain http is a
// test's alone.
func TestValidateRefusesAnAPIThatCannotWork(t *testing.T) {
	t.Setenv(InsecureAPIEnv, "")

	for _, api := range []string{"api-dev.veilnet.com.au", "http://api.veilnet.com.au", "https://", "https://:443", "ftp://x"} {
		c := base(ModeProxy)
		c.APIBaseURL = api

		if err := c.Validate(); err == nil {
			t.Errorf("Validate accepted apiBaseUrl %q", api)
		}
	}

	for _, api := range []string{"", DefaultAPIBaseURL, "https://api-dev.veilnet.com.au", "https://guardian.example:8443/v1"} {
		c := base(ModeProxy)
		c.APIBaseURL = api

		if err := c.Validate(); err != nil {
			t.Errorf("Validate refused apiBaseUrl %q: %v", api, err)
		}
	}

	t.Setenv(InsecureAPIEnv, "1")

	c := base(ModeProxy)
	c.APIBaseURL = "http://127.0.0.1:8080"

	if err := c.Validate(); err != nil {
		t.Errorf("Validate refused a test's plain-http API with the override set: %v", err)
	}
}

// Exports is the observer's records leaving as they are made: an export that is on and
// carries flows, and nothing less.
func TestExportsNeedsFlowsOn(t *testing.T) {
	for name, tc := range map[string]struct {
		e    *Export
		want bool
	}{
		"none":           {nil, false},
		"off":            {&Export{Endpoint: "c:4317", Flows: true}, false},
		"on, no flows":   {&Export{Enabled: true, Endpoint: "c:4317", Metrics: true}, false},
		"on, with flows": {&Export{Enabled: true, Endpoint: "c:4317", Flows: true}, true},
	} {
		if got := (&Config{Export: tc.e}).Exports(); got != tc.want {
			t.Errorf("%s: Exports %v, want %v", name, got, tc.want)
		}
	}
}

func TestPortAndUplinkAreRefusedTogether(t *testing.T) {
	c := base(ModeTUN)
	c.Uplink = "/dev/ttyUSB0"
	c.Port = 4711

	err := c.Validate()
	if err == nil {
		t.Fatal("a port beside an uplink should be refused: no socket is bound")
	}

	if !strings.Contains(err.Error(), "no port to choose") {
		t.Errorf("the error should say why; it said: %v", err)
	}

	// Either alone is fine.
	c.Port = 0
	if err := c.Validate(); err != nil {
		t.Errorf("an uplink alone should validate: %v", err)
	}

	c.Uplink, c.Port = "", 4711
	if err := c.Validate(); err != nil {
		t.Errorf("a port alone should validate: %v", err)
	}
}

func TestLANDiscoveryYesAndUplinkAreRefusedTogether(t *testing.T) {
	yes, no := true, false

	c := base(ModeTUN)
	c.Uplink = "/dev/ttyUSB0"
	c.LANDiscovery = &yes

	err := c.Validate()
	if err == nil {
		t.Fatal("--lan-discovery yes beside an uplink should be refused: there is no host network to probe")
	}

	if !strings.Contains(err.Error(), "no host network to probe") {
		t.Errorf("the error should say why; it said: %v", err)
	}

	// The two that are not an explicit ask are accepted, and this is the half worth
	// asserting: anchor turns the probe off beside an uplink regardless, so refusing
	// them would fail every machine that was configured once and later moved onto a
	// cable -- for a setting its operator never made.
	c.LANDiscovery = &no
	if err := c.Validate(); err != nil {
		t.Errorf("--lan-discovery no beside an uplink should validate: %v", err)
	}

	c.LANDiscovery = nil
	if err := c.Validate(); err != nil {
		t.Errorf("an unset lan-discovery beside an uplink should validate: %v", err)
	}

	// And yes is fine without the uplink.
	c.Uplink, c.LANDiscovery = "", &yes
	if err := c.Validate(); err != nil {
		t.Errorf("--lan-discovery yes alone should validate: %v", err)
	}
}

// TestLANDiscoveryRoundTripsAllThree: a *bool, so the document must tell "off" from
// "not set". omitempty drops a nil and keeps a pointer to false, which is the whole
// reason the field is a pointer -- a plain bool would read a persisted no back as an
// auto on the next start and hand the answer to the manifest.
func TestLANDiscoveryRoundTripsAllThree(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  *bool
	}{
		{"auto", nil},
		{"yes", func() *bool { v := true; return &v }()},
		{"no", func() *bool { v := false; return &v }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := pathstest.Root(t)

			want := base(ModeTUN)
			want.LANDiscovery = tc.set

			if err := Save(d, want); err != nil {
				t.Fatalf("Save: %v", err)
			}

			got, err := Load(d)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			switch {
			case tc.set == nil && got.LANDiscovery != nil:
				t.Errorf("auto came back as %v; it must stay absent", *got.LANDiscovery)
			case tc.set != nil && got.LANDiscovery == nil:
				t.Errorf("%v came back as auto; the setting was dropped", *tc.set)
			case tc.set != nil && *got.LANDiscovery != *tc.set:
				t.Errorf("lanDiscovery is %v, want %v", *got.LANDiscovery, *tc.set)
			}
		})
	}
}

// TestTuningSurvivesTheRoundTrip: the tuning, gateway and fallback fields are omitempty, so a
// zero value is absent from the document. What must not happen is a set one being dropped.
func TestTuningSurvivesTheRoundTrip(t *testing.T) {
	d := pathstest.Root(t)

	want := base(ModeTUN)
	want.Port = 4711
	want.LowLatency = true
	want.ServeExit = true
	want.Gateway = true
	want.UseExit = true
	want.FallbackPeers = []string{"anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@tls://seed.example:443"}
	want.FallbackListen = ":443"
	want.FallbackDomain = "gn1.veilnet.org"
	want.FallbackCert = "/etc/ssl/cert.pem"
	want.FallbackKey = "/etc/ssl/key.pem"
	want.FallbackPath = "/veil"
	want.FallbackAfter = "15s"
	want.FallbackAdvertise = []string{"https://gn1.veilnet.org/veil"}

	if err := Save(d, want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.Port != want.Port || got.LowLatency != want.LowLatency ||
		got.ServeExit != want.ServeExit || got.Gateway != want.Gateway || got.UseExit != want.UseExit ||
		len(got.FallbackPeers) != 1 || got.FallbackPeers[0] != want.FallbackPeers[0] ||
		got.FallbackListen != want.FallbackListen || got.FallbackDomain != want.FallbackDomain ||
		got.FallbackCert != want.FallbackCert || got.FallbackKey != want.FallbackKey ||
		got.FallbackPath != want.FallbackPath || got.FallbackAfter != want.FallbackAfter ||
		len(got.FallbackAdvertise) != 1 || got.FallbackAdvertise[0] != want.FallbackAdvertise[0] {
		t.Errorf("tuning/gateway/fallback did not survive round-trip: %+v", got)
	}
}

func TestGatewayAndFallbackRules(t *testing.T) {
	ip := "10.128.0.7/24"
	const peer = "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@tls://seed.example:443"

	for name, tc := range map[string]struct {
		mode Mode
		set  func(*Config)
		ok   bool
		says string
	}{
		"gateway with serveExit": {ModeTUN, func(c *Config) { c.ServeExit, c.Gateway = true, true }, true, ""},
		"gateway with subnets":   {ModeTUN, func(c *Config) { c.Subnets, c.Gateway = []string{"10.0.0.0/24"}, true }, true, ""},
		"gateway without exit or subnet": {
			ModeTUN, func(c *Config) { c.Gateway = true }, false, "requires --serve-exit or --subnet",
		},
		"gateway with proxies": {
			ModeProxy, func(c *Config) { c.ServeExit, c.Gateway = true, true }, false, "reverse proxies",
		},
		"gateway with ipv4": {
			ModeTUN, func(c *Config) { c.ServeExit, c.Gateway, c.IPv4 = true, true, &ip }, false, "--ipv4",
		},
		"gateway with useExit": {
			ModeTUN, func(c *Config) { c.Subnets, c.UseExit, c.Gateway = []string{"10.0.0.0/24"}, true, true }, false, "--use-exit",
		},
		"fallback listen self-signed": {
			ModeSeed, func(c *Config) { c.FallbackListen, c.FallbackPath = ":443", "/anchor" }, true, "",
		},
		"fallback listen port 0": {
			ModeSeed, func(c *Config) { c.FallbackListen = ":0" }, true, "",
		},
		"fallback listen acme": {
			ModeSeed, func(c *Config) { c.FallbackListen, c.FallbackDomain = ":443", "gn1.veilnet.org" }, true, "",
		},
		"fallback listen cert+key": {
			ModeSeed, func(c *Config) { c.FallbackListen, c.FallbackCert, c.FallbackKey = ":443", "/a.pem", "/a.key" }, true, "",
		},
		"fallback peers + after": {
			ModeTUN, func(c *Config) { c.FallbackPeers, c.FallbackAfter = []string{peer}, "15s" }, true, "",
		},
		"fallback domain without listen": {
			ModeSeed, func(c *Config) { c.FallbackDomain = "gn1.veilnet.org" }, false, "--fallback-listen",
		},
		"fallback path without listen": {
			ModeSeed, func(c *Config) { c.FallbackPath = "/anchor" }, false, "--fallback-listen",
		},
		"fallback cert+key without listen": {
			ModeSeed, func(c *Config) { c.FallbackCert, c.FallbackKey = "/a.pem", "/a.key" }, false, "--fallback-listen",
		},
		"fallback cert without key": {
			ModeSeed, func(c *Config) { c.FallbackListen, c.FallbackCert = ":443", "/a.pem" }, false, "together",
		},
		"fallback key without cert": {
			ModeSeed, func(c *Config) { c.FallbackListen, c.FallbackKey = ":443", "/a.key" }, false, "together",
		},
		"fallback domain with cert": {
			ModeSeed, func(c *Config) {
				c.FallbackListen, c.FallbackDomain, c.FallbackCert, c.FallbackKey = ":443", "gn1.veilnet.org", "/a.pem", "/a.key"
			}, false, "alternatives",
		},
		"fallback negative after": {
			ModeTUN, func(c *Config) { c.FallbackAfter = "-5s" }, false, "negative",
		},
		"fallback malformed after": {
			ModeTUN, func(c *Config) { c.FallbackAfter = "bogus" }, false, "duration",
		},
		"fallback beside uplink": {
			ModeSeed, func(c *Config) { c.Port, c.Uplink, c.FallbackListen = 0, "/dev/ttyUSB0", ":443" }, false, "uplink",
		},
		"fallback peers beside uplink": {
			ModeTUN, func(c *Config) { c.Uplink, c.FallbackPeers = "/dev/ttyUSB0", []string{peer} }, false, "uplink",
		},
		"fallback after > 0 beside uplink": {
			ModeTUN, func(c *Config) { c.Uplink, c.FallbackAfter = "/dev/ttyUSB0", "5s" }, false, "uplink",
		},
		"fallback after 0s beside uplink accepted": {
			ModeTUN, func(c *Config) { c.Uplink, c.FallbackAfter = "/dev/ttyUSB0", "0s" }, true, "",
		},
		"fallback malformed after beside uplink reports duration": {
			ModeTUN, func(c *Config) { c.Uplink, c.FallbackAfter = "/dev/ttyUSB0", "bogus" }, false, "duration",
		},
		"installedBy app alone": {
			ModeTUN, func(c *Config) { c.InstalledBy = InstalledByApp }, true, "",
		},
		"renewedBy app alone": {
			ModeTUN, func(c *Config) { c.RenewedBy = RenewedByApp }, true, "",
		},
		"installedBy unknown value": {
			ModeTUN, func(c *Config) { c.InstalledBy = "manual" }, false, "installedBy",
		},
		"renewedBy unknown value": {
			ModeTUN, func(c *Config) { c.RenewedBy = "manual" }, false, "renewedBy",
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := base(tc.mode)
			tc.set(c)

			err := c.Validate()
			switch {
			case tc.ok && err != nil:
				t.Errorf("refused: %v", err)
			case !tc.ok && err == nil:
				t.Error("accepted")
			case !tc.ok && !strings.Contains(err.Error(), tc.says):
				t.Errorf("error = %v, want substring %q", err, tc.says)
			}
		})
	}
}

func TestCheckRedirect(t *testing.T) {
	t.Setenv(InsecureAPIEnv, "")

	req := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}

		return &http.Request{URL: u, Header: http.Header{"Authorization": []string{"Bearer secret"}}}
	}

	origin := req("https://api.example.com/v1")

	sameHost := CheckRedirect(true, 2)
	if err := sameHost(req("https://other.example.com/v2"), []*http.Request{origin}); err == nil || !strings.Contains(err.Error(), "refusing a redirect") {
		t.Errorf("same-host policy allowed cross-host redirect: %v", err)
	}

	if err := sameHost(req("http://api.example.com/v2"), []*http.Request{origin}); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Errorf("same-host policy allowed http downgrade: %v", err)
	}

	if err := sameHost(req("https://api.example.com/v3"), []*http.Request{origin, origin}); err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Errorf("same-host policy exceeded redirect limit: %v", err)
	}

	crossHost := CheckRedirect(false, 2)
	sub := req("https://sub.api.example.com/asset")
	if err := crossHost(sub, []*http.Request{origin}); err != nil {
		t.Fatalf("cross-host https redirect refused: %v", err)
	}

	if got := sub.Header.Get("Authorization"); got != "" {
		t.Errorf("cross-host redirect kept Authorization header %q", got)
	}

	same := req("https://api.example.com/next")
	if err := crossHost(same, []*http.Request{origin}); err != nil {
		t.Fatalf("same-host redirect under cross-host policy refused: %v", err)
	}

	if got := same.Header.Get("Authorization"); got != "Bearer secret" {
		t.Errorf("same-host redirect stripped Authorization header: %q", got)
	}

	upper := req("https://API.EXAMPLE.COM/v2")
	if err := sameHost(upper, []*http.Request{origin}); err != nil {
		t.Errorf("same-host policy refused case-folded host redirect: %v", err)
	}

	if err := crossHost(upper, []*http.Request{origin}); err != nil {
		t.Fatalf("cross-host policy refused case-folded host redirect: %v", err)
	}

	if got := upper.Header.Get("Authorization"); got != "Bearer secret" {
		t.Errorf("case-folded same-host redirect stripped Authorization header: %q", got)
	}

	// Under CONFLUX_ALLOW_INSECURE_API=1, plain http URLs pass checkParsedAPIURL, so scheme
	// changes must still be refused on same-host redirects and strip Authorization cross-host.
	t.Setenv(InsecureAPIEnv, "1")

	if err := sameHost(req("http://api.example.com/v2"), []*http.Request{origin}); err == nil || !strings.Contains(err.Error(), "refusing a redirect") {
		t.Errorf("same-host policy allowed scheme downgrade under %s=1: %v", InsecureAPIEnv, err)
	}

	downgraded := req("http://api.example.com/v2")
	if err := crossHost(downgraded, []*http.Request{origin}); err != nil {
		t.Fatalf("cross-host policy refused scheme-changing redirect under %s=1: %v", InsecureAPIEnv, err)
	}

	if got := downgraded.Header.Get("Authorization"); got != "" {
		t.Errorf("scheme-changing redirect kept Authorization header %q", got)
	}
}
