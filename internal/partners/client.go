package partners

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// CallTimeout bounds every call to a partner.
	CallTimeout = 5 * time.Second
	// MaxAnswer caps what a partner's answer may hold.
	MaxAnswer = 64 << 10
)

// Client is the only way an adapter reaches a partner: https, public
// addresses, no redirects, a timeout and a size cap. AllowPrivate, for dev mode
// and tests, lifts the address and scheme rules.
type Client struct {
	AllowPrivate bool
	http         *http.Client
	// calls counts requests, so the shared checks can see an adapter used this client.
	calls atomic.Int64
}

// Calls is how many requests went through this client.
func (c *Client) Calls() int64 { return c.calls.Load() }

// NewClient builds the guarded client.
func NewClient(allowPrivate bool) *Client {
	c := &Client{AllowPrivate: allowPrivate}
	dialer := &net.Dialer{Timeout: CallTimeout, Control: c.control}
	c.http = &http.Client{
		Timeout: CallTimeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   CallTimeout,
			ResponseHeaderTimeout: CallTimeout,
			Proxy:                 nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

// control runs on the address actually dialed, after DNS, so a name that
// resolves to the internal network is refused even if it didn't when saved.
func (c *Client) control(_, address string, _ syscall.RawConn) error {
	if c.AllowPrivate {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !public(addr) {
		return fmt.Errorf("partner address %s is not public", host)
	}
	return nil
}

func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast()
}

// CheckURL refuses a URL an admin sets that the client would refuse to call.
func (c *Client) CheckURL(ctx context.Context, setting, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return Invalid(setting, "not a URL")
	}
	if c.AllowPrivate {
		if u.Scheme != "https" && u.Scheme != "http" {
			return Invalid(setting, "must be http or https")
		}
		return nil
	}
	if u.Scheme != "https" {
		return Invalid(setting, "must be https")
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil {
		return Invalid(setting, "host not found")
	}
	for _, a := range addrs {
		if !public(a) {
			return Invalid(setting, "resolves to a private address")
		}
	}
	return nil
}

// Do calls a partner and reads at most MaxAnswer bytes. A failure to reach it,
// a redirect, a 5xx or an oversize answer is ErrUnavailable; any other status
// is returned for the adapter to judge.
func (c *Client) Do(req *http.Request) (status int, body []byte, err error) {
	c.calls.Add(1)
	if !c.AllowPrivate && req.URL.Scheme != "https" {
		return 0, nil, Unavailable("not https")
	}
	res, err := c.http.Do(req)
	if err != nil {
		var failure *url.Error
		if errors.As(err, &failure) {
			err = failure.Err
		}
		return 0, nil, Unavailable(err.Error())
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return 0, nil, Unavailable("partner redirected")
	}
	if res.StatusCode >= 500 {
		return 0, nil, Unavailable(res.Status)
	}
	body, err = io.ReadAll(io.LimitReader(res.Body, MaxAnswer+1))
	if err != nil {
		return 0, nil, Unavailable("read answer")
	}
	if len(body) > MaxAnswer {
		return 0, nil, Unavailable("answer too large")
	}
	return res.StatusCode, body, nil
}
