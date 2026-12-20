package enrol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/version"
)

const (
	// maxBody bounds what a compromised or confused server can make conflux hold
	// in memory. A manifest is a few kilobytes; a megabyte is generous.
	maxBody = 1 << 20

	// requestTimeout covers the whole exchange including TLS. Enrolment happens on
	// a path a user is watching, so it fails rather than hangs.
	requestTimeout = 30 * time.Second

	// enrolPath is the alpha realm's enrolment route. Renewal has no constant: the
	// route is whatever the manifest names, so the issuer of a credential is what is
	// asked to renew it.
	enrolPath = "/ghosts/alpha"

	// maxRedirects bounds a chain of same-host redirects.
	maxRedirects = 3
)

// defaultHTTP is the transport every Client shares unless given its own: Go's
// default, which keeps idle connections for a bounded time and honours a proxy in
// the environment, and redirects that stay on one host and on https.
var defaultHTTP = &http.Client{
	Timeout:   requestTimeout,
	Transport: http.DefaultTransport.(*http.Transport).Clone(),

	// A credential request that follows a redirect to another host is a credential
	// request aimed somewhere conflux did not choose, and one that follows it to
	// plain http hands a renewal bearer to the path. Go keeps an Authorization
	// header across a same-host redirect, so the scheme is checked as well.
	CheckRedirect: config.CheckRedirect(true, maxRedirects),
}

// Client talks to the enrolment API.
type Client struct {
	// BaseURL is where enrolment happens. Empty means the production API.
	BaseURL string

	// HTTP is the transport. Nil means defaultHTTP.
	HTTP *http.Client

	// Now is the clock, injectable so the skew check is testable.
	Now func() time.Time

	// Auth is how a renewal identifies itself, resolved from the stored manifest
	// by Manifest.Auth. The zero value sends nothing, which is the alpha realm.
	// Enrol ignores it: enrolment is what draws a credential, so it cannot hold one.
	Auth Auth

	// offset is the issuer's clock less this one's, as the last call measured it: signed, so
	// the issuer's now is now+offset whichever of the two is ahead.
	offset   time.Duration
	measured bool
}

// ErrNoTaints is an enrolment asked to request no compartment at all.
//
// The alpha realm's default compartment is the one every untainted device shares,
// which is what lets any user there reach any other; a machine somebody is joining to
// their own network is never put there, so the request is refused before it is sent.
var ErrNoTaints = errors.New(
	"enrol: no taint to ask for: the alpha realm's default compartment is shared with every untainted device, " +
		"and conflux never asks for it")

// Renewal is what the renew route hands back.
type Renewal struct {
	// Chain is the raw credential bytes, already base64-decoded. The API sends
	// base64 while `anchorctl renew -cred -` (and `observe -cred -`) reads raw
	// bytes on stdin, so the decoding happens here, once, rather than being got
	// backwards at the call site -- where it presents as a credential the daemon
	// refuses, with nothing saying the encoding is why.
	Chain []byte

	// NotAfter is when the new chain stops verifying.
	NotAfter time.Time

	// Bootstrap is the issuer's bootstrap list as of this renewal, or nil when the
	// answer carried none conflux can use -- absent, empty, or with an entry anchor
	// would skip. Nil keeps the manifest's own: a list is worth refreshing, never
	// worth failing a renewal over, and never worth replacing with part of one.
	Bootstrap []string

	// FallbackPeers is the issuer's stream-fallback peer list as of this renewal,
	// or nil when absent or carrying an invalid entry (keeping the manifest's own).
	// A non-nil empty slice explicitly clears stale fallbackPeers from the manifest.
	FallbackPeers *[]string
}

// SkewError means the local clock disagrees with the server's badly enough that
// nothing else will work: anchor refuses a credential that starts in its future, and
// further out the handshake itself fails, as a TLS alert that looks exactly like a
// wrong realm. Worth its own error so the message can say "NTP" rather than leaving
// somebody to work it out from a refused credential or a handshake failure.
type SkewError struct{ By time.Duration }

func (e *SkewError) Error() string {
	return fmt.Sprintf(
		"this machine's clock is %s away from the server's, and the overlay will not start or connect on it.\n"+
			"  fix the clock first (timedatectl set-ntp true, or the equivalent), then try again",
		e.By.Round(time.Second))
}

// CheckSkew refuses a measured skew past the limit.
func CheckSkew(skew, limit time.Duration) error {
	if skew > limit {
		return &SkewError{By: skew}
	}

	return nil
}

// Skew is how far this machine's clock was from the server's on this client's last
// call, in either direction, and whether that call measured it at all.
func (c *Client) Skew() (time.Duration, bool) { return c.offset.Abs(), c.measured }

func (c *Client) base() string {
	if c.BaseURL == "" {
		return config.DefaultAPIBaseURL
	}

	return strings.TrimRight(c.BaseURL, "/")
}

func (c *Client) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}

	return c.Now()
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}

	return defaultHTTP
}

// Enrol draws a new identity and the credential that admits it, in the compartments
// taints names.
//
// The credential commits to those taints, and anchor starts the identity under no
// others, so they are asked for here rather than chosen later: the first machine of a
// network asks for one conflux minted, and every machine joining it asks for the same.
// An empty set is ErrNoTaints, refused before anything is sent.
//
// Called only when enrolling a fresh identity (when there is no manifest on disk, or for
// an ephemeral run with no --manifest). It must never be a fallback for a failed renewal:
// a new enrolment is a new identity, a new AnchorID and a new overlay address, and every
// peer that had the old one is orphaned with nothing said.
//
// The envelope is returned as it arrived and not decoded here. It is the only copy of
// the identity in existence, so the caller writes it to disk before anything else is
// done with it -- a document this build cannot read is one a later conflux can, and
// discarding it would lose the identity for good.
func (c *Client) Enrol(ctx context.Context, taints []string) (config.Envelope, error) {
	if len(taints) == 0 {
		return nil, ErrNoTaints
	}

	if err := config.ValidateTaints(taints); err != nil {
		return nil, fmt.Errorf("enrol: %w", err)
	}

	u := c.base() + enrolPath

	if err := config.CheckAPIURL(u); err != nil {
		return nil, err
	}

	body, err := json.Marshal(struct {
		Taints []string `json:"taints"`
	}{taints})
	if err != nil {
		return nil, err
	}

	var out struct {
		Credentials string `json:"credentials"`
	}

	// Auth{}, named rather than omitted. Enrolment is what draws a credential, so
	// there is nothing to present, and a client configured for a renewal must not
	// leak that configuration into the one call that happens before it exists.
	b, err := c.do(ctx, http.MethodPost, u, body, Auth{})
	if err != nil {
		return nil, fmt.Errorf("enrol: %w", err)
	}

	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("enrol: the response is not the JSON expected: %w", err)
	}

	env := config.Envelope(strings.TrimSpace(out.Credentials))
	if len(env) == 0 {
		return nil, errors.New("enrol: the server returned no credentials")
	}

	return env, nil
}

// Renew asks for a fresh chain for an anchor that already exists, in the compartments
// taints names -- the ones its credential grants, read from the stored manifest.
//
// The issuer keeps no record of them to read back, and the running anchor refuses a
// chain granting any other set, so a renewal restates them; changing compartments is
// enrolling again. One body for every issuer: the alpha route reads it as it is, and a
// guardian reads the same with its bearer beside it.
//
// renewalURL comes out of the stored manifest. It is checked against the base URL's
// host: the document is one conflux stores and re-reads, and a POST sent wherever a
// stored field points is a hole worth closing on the way in.
func (c *Client) Renew(ctx context.Context, renewalURL, anchorID string, taints []string) (Renewal, error) {
	if anchorID == "" {
		return Renewal{}, errors.New("renew: no AnchorID; the anchor has to have started at least once")
	}

	if err := config.ValidateAnchorID(anchorID); err != nil {
		return Renewal{}, fmt.Errorf("renew: %w", err)
	}

	if renewalURL == "" {
		return Renewal{}, errors.New("renew: the credential names no renewal URL, so there is nowhere to renew it")
	}

	target, err := config.ParseAPIURL(renewalURL)
	if err != nil {
		return Renewal{}, err
	}

	if err := SameHost(target, c.base()); err != nil {
		return Renewal{}, err
	}

	// [] rather than null for a credential that grants none: the route defaults a missing
	// list, not a null one.
	if taints == nil {
		taints = []string{}
	}

	body, err := json.Marshal(struct {
		AnchorID string   `json:"anchorId"`
		Taints   []string `json:"taints"`
	}{anchorID, taints})
	if err != nil {
		return Renewal{}, err
	}

	b, err := c.do(ctx, http.MethodPost, renewalURL, body, c.Auth)
	if err != nil {
		return Renewal{}, fmt.Errorf("renew: %w", err)
	}

	// Now is taken as the issuer's clock had it, as far as this one was measured off it, so a
	// clock running ahead of the issuer's is not refused a fresh chain, and one running behind
	// it does not take a chain the issuer's clock has seen expire.
	r, err := DecodeRenewal(b, c.now().Add(c.offset))
	if err != nil {
		return Renewal{}, fmt.Errorf("renew: %w", err)
	}

	return r, nil
}

// DecodeRenewal reads b as the renew route answers it, at now: the chain, base64, which it
// decodes; its expiry; and the issuer's bootstrap and fallbackPeers lists where anchor would dial
// every entry of one (see Renewal). Fields it does not know are passed over, as a route that
// adds one asks of every reader. An answer with no chain, or an expiry that is not a timestamp
// or has passed at now, is no renewal: anchor would refuse the chain, and the state would
// record a window already over, due again at once.
//
// What Renew reads the issuer's answer by, and the control channel's push-renewal the answer an
// app had from it.
func DecodeRenewal(b []byte, now time.Time) (Renewal, error) {
	var out struct {
		Chain         string    `json:"chain"`
		NotAfter      string    `json:"notAfter"`
		Bootstrap     []string  `json:"bootstrap"`
		FallbackPeers *[]string `json:"fallbackPeers"`
	}

	if err := json.Unmarshal(b, &out); err != nil {
		return Renewal{}, fmt.Errorf("the renewal is not the renew route's answer: %w", err)
	}

	chain, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out.Chain))
	if err != nil {
		return Renewal{}, fmt.Errorf("the returned chain is not base64: %w", err)
	}

	if len(chain) == 0 {
		return Renewal{}, errors.New("the returned chain is empty")
	}

	notAfter, err := time.Parse(time.RFC3339, strings.TrimSpace(out.NotAfter))
	if err != nil {
		return Renewal{}, fmt.Errorf("the returned expiry %q is not a timestamp", out.NotAfter)
	}

	if !notAfter.After(now) {
		return Renewal{}, fmt.Errorf("the returned expiry %s has passed", out.NotAfter)
	}

	return Renewal{
		Chain:         chain,
		NotAfter:      notAfter.UTC(),
		Bootstrap:     usableBootstrap(out.Bootstrap),
		FallbackPeers: usableFallbackPeers(out.FallbackPeers),
	}, nil
}

// usableBootstrap is the list when every entry is one anchor would dial, and nil
// otherwise. See Renewal.Bootstrap.
func usableBootstrap(list []string) []string {
	if len(list) == 0 || config.ValidatePeers(list) != nil {
		return nil
	}

	return list
}

// usableFallbackPeers validates a renewal's fallbackPeers field: nil when omitted
// or carrying any entry anchor would refuse (leaving the manifest's list intact),
// and a non-nil pointer (including to an empty slice) when valid.
func usableFallbackPeers(list *[]string) *[]string {
	if list == nil || config.ValidateFallbackPeers(*list) != nil {
		return nil
	}

	return list
}

func (c *Client) do(ctx context.Context, method, u string, body []byte, auth Auth) ([]byte, error) {
	c.offset, c.measured = 0, false

	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", version.UserAgent())

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	auth.apply(req)

	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	c.recordSkew(resp)

	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("read the response: %w", err)
	}

	if len(b) > maxBody {
		return nil, fmt.Errorf("the response exceeded %d bytes", maxBody)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &HTTPError{Status: resp.StatusCode, Body: string(b[:min(len(b), 4096)])}
	}

	return b, nil
}

// recordSkew notes how far off the local clock is. It does not fail the call -- the
// call already worked -- but it gives the caller something to refuse on.
func (c *Client) recordSkew(resp *http.Response) {
	served, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return
	}

	c.offset, c.measured = served.Sub(c.now()), true
}

// HTTPError is a non-2xx, with enough of the body to be diagnosable and not so much
// that a hostile server can fill a terminal.
type HTTPError struct {
	Status int
	Body   string
}

// Error names the status and what the server said. The API answers a refusal as
// {"message": ..., "error": ..., "statusCode": ...} -- the message a string, or a list
// of them when a request fails validation -- so the message is what is shown when there
// is one, and the body as it came otherwise.
func (e *HTTPError) Error() string {
	status := fmt.Sprintf("the server answered %d %s", e.Status, http.StatusText(e.Status))

	var refusal struct {
		Message json.RawMessage `json:"message"`
	}

	if json.Unmarshal([]byte(e.Body), &refusal) == nil {
		var one string
		var many []string

		switch {
		case json.Unmarshal(refusal.Message, &one) == nil && one != "":
			return status + ": " + one
		case json.Unmarshal(refusal.Message, &many) == nil && len(many) > 0:
			return status + ": " + strings.Join(many, "; ")
		}
	}

	if e.Body == "" {
		return status
	}

	return status + ": " + e.Body
}

// SameHost is the check that a stored field cannot redirect a POST: renewal, the renewal URL
// as config.ParseAPIURL parsed it, which both callers have done to check it, on apiBase's host.
//
// Exported because `conflux enrol` asks it too, before anything is written: a
// credential whose renewal URL names a host the configuration does not is one whose
// first renewal would be refused, months later -- so the question is asked while a
// person is present to fix it. One implementation, because two answers to one
// question means the more permissive of them is the way in.
func SameHost(renewal *url.URL, apiBase string) error {
	base, err := url.Parse(apiBase)
	if err != nil {
		return fmt.Errorf("the API base %q is not a URL: %w", apiBase, err)
	}

	if !strings.EqualFold(renewal.Host, base.Host) {
		return fmt.Errorf(
			"the stored credential names %s for renewal and this conflux is configured for %s; refusing to send it elsewhere",
			renewal.Host, base.Host)
	}

	return nil
}
