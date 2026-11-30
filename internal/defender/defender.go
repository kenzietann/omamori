// Package defender submits one operator-selected Defender for Endpoint isolation action.
package defender

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	api   = "https://api.security.microsoft.com/api"
	scope = "https://api.securitycenter.microsoft.com/.default"
)

var (
	guid      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	machineID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)
)

func ValidApplicationID(id string) bool { return guid.MatchString(id) }
func ValidMachine(id string) bool       { return machineID.MatchString(id) }
func ValidAction(id string) bool        { return guid.MatchString(id) }

type Client struct {
	Tenant      string
	app, secret string
	http        *http.Client
}

func New(tenant, app, secret string, transport http.RoundTripper) (*Client, error) {
	if !guid.MatchString(tenant) || !guid.MatchString(app) || secret == "" {
		return nil, errors.New("open Settings → Configure Defender connection, or set OMAMORI_MDE_TENANT_ID, OMAMORI_MDE_CLIENT_ID and OMAMORI_MDE_CLIENT_SECRET before starting")
	}
	return &Client{Tenant: strings.ToLower(tenant), app: app, secret: secret, http: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type HTTPError struct {
	Code  int
	after time.Duration
}

func (e HTTPError) Error() string {
	switch e.Code {
	case 401, 403:
		return fmt.Sprintf("Defender denied access (HTTP %d). Check the tenant, application permissions and admin consent", e.Code)
	case 404:
		return "Defender could not find that identifier (HTTP 404)"
	case 429:
		return "Defender rate limited this request (HTTP 429). Refresh the receipt later"
	default:
		return fmt.Sprintf("Defender returned HTTP %d", e.Code)
	}
}

// Only classify definitive client-side refusals as rejected. Ambiguous submissions need reconciliation.
func Rejected(err error) bool {
	var e HTTPError
	return errors.As(err, &e) && e.Code >= 400 && e.Code < 500 && e.Code != 408 && e.Code != 409
}

func (c *Client) Authenticate(ctx context.Context) (*Session, error) {
	form := url.Values{"client_id": {c.app}, "client_secret": {c.secret}, "scope": {scope}, "grant_type": {"client_credentials"}}
	var result struct {
		Token string `json:"access_token"`
	}
	if err := c.request(ctx, http.MethodPost, "https://login.microsoftonline.com/"+c.Tenant+"/oauth2/v2.0/token", "application/x-www-form-urlencoded", form.Encode(), "", http.StatusOK, &result); err != nil {
		return nil, err
	}
	if result.Token == "" || strings.ContainsAny(result.Token, " \t\r\n") {
		return nil, errors.New("Microsoft returned an invalid access token")
	}
	return &Session{client: c, token: result.Token}, nil
}

type Session struct {
	client *Client
	token  string
}
type Machine struct {
	ID         string `json:"id"`
	Name       string `json:"computerDnsName"`
	OS         string `json:"osPlatform"`
	Onboarding string `json:"onboardingStatus"`
}
type Action struct {
	ID      string `json:"id"`
	Machine string `json:"machineId"`
	Type    string `json:"type"`
	Status  string `json:"status"`
	Comment string `json:"requestorComment"`
	Scope   string `json:"scope"`
}

func (s *Session) Machine(ctx context.Context, id string) (Machine, error) {
	var m Machine
	if !ValidMachine(id) {
		return m, errors.New("enter one Defender machine ID")
	}
	err := s.get(ctx, "/machines/"+id, &m)
	if err == nil && !strings.EqualFold(m.ID, id) {
		return Machine{}, errors.New("Defender returned a different machine ID")
	}
	return m, err
}

func (s *Session) Submit(ctx context.Context, device, operation, comment string) (Action, error) {
	var a Action
	if !ValidMachine(device) || operation != "Isolate" && operation != "Unisolate" || comment == "" {
		return a, errors.New("invalid single-device action")
	}
	payload := map[string]string{"Comment": comment}
	if operation == "Isolate" {
		payload["IsolationType"] = "Full"
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return a, err
	}
	err = s.client.request(ctx, http.MethodPost, api+"/machines/"+device+"/"+strings.ToLower(operation), "application/json", string(body), s.token, http.StatusCreated, &a)
	return a, err
}
func (s *Session) Action(ctx context.Context, id string) (Action, error) {
	var a Action
	if !ValidAction(id) {
		return a, errors.New("enter the Defender action GUID")
	}
	if err := s.get(ctx, "/machineactions/"+id, &a); err != nil {
		return a, err
	}
	if !strings.EqualFold(a.ID, id) {
		return Action{}, errors.New("Defender returned a different action ID")
	}
	return a, nil
}

func (a Action) Matches(device, op string) bool {
	if !ValidAction(a.ID) || !strings.EqualFold(a.Machine, device) || a.Type != op || op == "Isolate" && a.Scope != "" && a.Scope != "Full" {
		return false
	}
	switch a.Status {
	case "Pending", "InProgress", "Succeeded", "Failed", "TimeOut", "Cancelled":
		return true
	}
	return false
}

// Retry reads only. A timed-out mutation may already have reached Defender.
func (s *Session) get(ctx context.Context, path string, out any) error {
	for attempt := 0; ; attempt++ {
		err := s.client.request(ctx, http.MethodGet, api+path, "", "", s.token, http.StatusOK, out)
		var status HTTPError
		if attempt >= 2 || !errors.As(err, &status) || status.Code != 429 && status.Code != 503 {
			return err
		}
		wait := status.after
		if wait > 5*time.Second {
			return err
		}
		if wait <= 0 {
			wait = time.Duration(attempt+1) * time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) request(ctx context.Context, method, target, kind, body, token string, expected int, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
	if err != nil {
		return errors.New("invalid Defender request")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if kind != "" {
		req.Header.Set("Content-Type", kind)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("the Defender connection failed before a response could be verified")
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		var after time.Duration
		header := resp.Header.Get("Retry-After")
		if n, err := strconv.ParseUint(header, 10, 32); err == nil {
			after = time.Duration(n) * time.Second
		} else if t, err := http.ParseTime(header); err == nil {
			after = time.Until(t)
		}
		return HTTPError{Code: resp.StatusCode, after: after}
	}
	const max = 128 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || len(raw) > max || json.Unmarshal(raw, out) != nil {
		return errors.New("Defender returned an unreadable response")
	}
	return nil
}
