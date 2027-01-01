package block

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const note = "omamori"

// Cloudflare blocks with the IP Access Rules of one zone, before a request reaches the server.
type Cloudflare struct {
	token, zone, base string
	client            *http.Client
}

var zoneID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// NewCloudflare takes a token that may edit the firewall services of the zone, and nothing else.
func NewCloudflare(token, zone string) (*Cloudflare, error) {
	if token == "" || !zoneID.MatchString(zone) {
		return nil, errors.New("set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID (32 letters and digits, on the overview page of your domain)")
	}

	return &Cloudflare{token: token, zone: zone, base: "https://api.cloudflare.com/client/v4", client: &http.Client{Timeout: 10 * time.Second}}, nil
}

type rule struct {
	ID            string `json:"id,omitempty"`
	Mode          string `json:"mode"`
	Notes         string `json:"notes"`
	Configuration struct {
		Target string `json:"target"`
		Value  string `json:"value"`
	} `json:"configuration"`
}

func describe(client netip.Prefix) rule {
	wanted := rule{Mode: "block", Notes: note}
	wanted.Configuration.Target, wanted.Configuration.Value = "ip", client.Addr().String()
	if !client.IsSingleIP() {
		wanted.Configuration.Target, wanted.Configuration.Value = "ip_range", client.String()
	}

	return wanted
}

func (cloudflare *Cloudflare) Block(ctx context.Context, client netip.Prefix) (string, error) {
	var made rule
	err := cloudflare.call(ctx, http.MethodPost, "", describe(client), &made)
	if err == nil {
		return made.ID, nil
	}
	// A rule from before a crash is already there and does the job.
	if found, findErr := cloudflare.find(ctx, client); findErr == nil && found != "" {
		return found, nil
	}

	return "", err
}

func (cloudflare *Cloudflare) Unblock(ctx context.Context, client netip.Prefix, id string) error {
	if id == "" {
		found, err := cloudflare.find(ctx, client)
		if err != nil || found == "" {
			return err
		}
		id = found
	}
	err := cloudflare.call(ctx, http.MethodDelete, "/"+url.PathEscape(id), nil, nil)
	var status statusError
	if errors.As(err, &status) && status.code == http.StatusNotFound {
		return nil // somebody took it out by hand
	}

	return err
}

// find looks for a rule that Omamori made. Rules of a person are never touched.
func (cloudflare *Cloudflare) find(ctx context.Context, client netip.Prefix) (string, error) {
	wanted := describe(client)
	query := url.Values{"configuration.value": {wanted.Configuration.Value}, "notes": {note}, "match": {"all"}, "per_page": {"20"}}
	var rules []rule
	if err := cloudflare.call(ctx, http.MethodGet, "?"+query.Encode(), nil, &rules); err != nil {
		return "", err
	}
	for _, found := range rules {
		if found.Notes == note && found.Mode == "block" && found.Configuration.Value == wanted.Configuration.Value {
			return found.ID, nil
		}
	}

	return "", nil
}

// Check asks for one rule, to see that the token and the zone are right before they are needed.
func (cloudflare *Cloudflare) Check(ctx context.Context) error {
	return cloudflare.call(ctx, http.MethodGet, "?per_page=5", nil, nil)
}

type statusError struct {
	code    int
	message string
}

func (err statusError) Error() string {
	return fmt.Sprintf("Cloudflare answered %d: %s", err.code, err.message)
}

func (cloudflare *Cloudflare) call(ctx context.Context, method, path string, body, result any) error {
	var content io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		content = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, cloudflare.base+"/zones/"+cloudflare.zone+"/firewall/access_rules/rules"+path, content)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+cloudflare.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := cloudflare.client.Do(request)
	if err != nil {
		return errors.New("Cloudflare could not be reached")
	}
	defer response.Body.Close()

	var answer struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&answer)
	if response.StatusCode >= 300 || !answer.Success {
		messages := make([]string, 0, len(answer.Errors))
		for _, one := range answer.Errors {
			messages = append(messages, one.Message)
		}
		return statusError{code: response.StatusCode, message: strings.Join(messages, "; ")}
	}
	if decodeErr != nil {
		return errors.New("the answer of Cloudflare could not be read")
	}
	if result != nil {
		return json.Unmarshal(answer.Result, result)
	}

	return nil
}
