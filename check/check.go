// Package check resolves a hostname's CNAME chain and decides whether it looks
// vulnerable to subdomain takeover.
package check

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"takeovercheck/fingerprints"
)

// Status classifies a host.
type Status string

const (
	StatusOK          Status = "ok"
	StatusVulnerable  Status = "vulnerable"
	StatusPotential   Status = "potential"
	StatusNoResolve   Status = "nxdomain"
	StatusError       Status = "error"
)

// Result is the verdict for one host.
type Result struct {
	Host    string `json:"host"`
	CNAME   string `json:"cname,omitempty"`
	Service string `json:"service,omitempty"`
	Status  Status `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

// Checker performs takeover checks.
type Checker struct {
	HTTPTimeout time.Duration
	DNSTimeout  time.Duration
	client      *http.Client
}

// New returns a Checker with sensible defaults.
func New(httpTimeout, dnsTimeout time.Duration) *Checker {
	return &Checker{
		HTTPTimeout: httpTimeout,
		DNSTimeout:  dnsTimeout,
		client: &http.Client{
			Timeout: httpTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *Checker) cname(host string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.DNSTimeout)
	defer cancel()
	var r net.Resolver
	return r.LookupCNAME(ctx, host)
}

func (c *Checker) resolves(host string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), c.DNSTimeout)
	defer cancel()
	var r net.Resolver
	addrs, err := r.LookupHost(ctx, host)
	return err == nil && len(addrs) > 0
}

func (c *Checker) fetchBody(host string) string {
	for _, scheme := range []string{"https://", "http://"} {
		req, err := http.NewRequest(http.MethodGet, scheme+host, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "takeovercheck/1.0")
		resp, err := c.client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return string(body)
	}
	return ""
}

// Check evaluates a single host.
func (c *Checker) Check(host string) Result {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	cname, err := c.cname(host)
	cname = strings.TrimSuffix(cname, ".")

	// A CNAME equal to the host means there was none.
	if err != nil || cname == "" || cname == host {
		if !c.resolves(host) {
			return Result{Host: host, Status: StatusNoResolve, Detail: "does not resolve"}
		}
		return Result{Host: host, Status: StatusOK}
	}

	fp, matched := fingerprints.MatchCNAME(cname)
	if !matched {
		return Result{Host: host, CNAME: cname, Status: StatusOK}
	}

	// If the CNAME target no longer resolves, the backing resource is likely gone
	// and there is no point fetching the body.
	targetResolves := c.resolves(cname)
	var body string
	if targetResolves {
		body = c.fetchBody(host)
	}
	return classify(host, cname, fp, matched, targetResolves, body)
}

// classify turns DNS/HTTP observations into a verdict. Pure: no I/O, so it is
// unit-tested directly.
func classify(host, cname string, fp fingerprints.Fingerprint, matched, targetResolves bool, body string) Result {
	if !matched {
		return Result{Host: host, CNAME: cname, Status: StatusOK}
	}
	res := Result{Host: host, CNAME: cname, Service: fp.Service}
	if !targetResolves {
		res.Status = StatusVulnerable
		res.Detail = "points at " + fp.Service + " but the target no longer resolves"
		return res
	}
	switch {
	case fp.BodyMatches(body) && fp.Vulnerable:
		res.Status = StatusVulnerable
		res.Detail = "unclaimed " + fp.Service + " resource (fingerprint matched)"
	case fp.BodyMatches(body):
		res.Status = StatusPotential
		res.Detail = fp.Service + " fingerprint matched but service may not be claimable"
	default:
		res.Status = StatusOK
		res.Detail = "points at " + fp.Service + " and appears claimed"
	}
	return res
}
