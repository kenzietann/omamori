package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/kenzietann/omamori/internal/defender"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/taskrun"
	"github.com/kenzietann/omamori/internal/tui"
)

type mdeRoundTrip func(*http.Request) (*http.Response, error)

func (f mdeRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestDefenderActionsUseSingleConfirmedDispatchAndRecoverUnknownDelivery(t *testing.T) {
	const tenant = "01010101-0000-0000-0000-000000000001"
	const app = "02020202-0000-0000-0000-000000000002"
	const device = "c0de123456"
	const action = "aaaabbbb-0000-cccc-1111-dddd2222eeee"
	const syntheticSecret = "synthetic-application-secret"
	const syntheticToken = "synthetic-access-token"
	var mu sync.Mutex
	var posts, requests atomic.Int32
	var marker, operation string
	ambiguous := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests.Add(1)
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			if r.Method != "POST" || r.FormValue("client_secret") != syntheticSecret || r.FormValue("scope") != "https://api.securitycenter.microsoft.com/.default" {
				t.Error("bad auth request")
			}
			json.NewEncoder(w).Encode(map[string]string{"access_token": syntheticToken})
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+syntheticToken {
			t.Error("missing auth token")
		}
		switch {
		case r.URL.Path == "/api/machines/"+device:
			json.NewEncoder(w).Encode(defender.Machine{ID: device, Name: "unit.test", Onboarding: "Onboarded"})
		case r.Method == "POST" && (r.URL.Path == "/api/machines/"+device+"/isolate" || r.URL.Path == "/api/machines/"+device+"/unisolate"):
			posts.Add(1)
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if !strings.Contains(body["Comment"], " [Omamori act_") || strings.Contains(body["Comment"], "03-1234-5678") {
				t.Errorf("invalid correlation or unredacted reason %q", body["Comment"])
			}
			marker = body["Comment"]
			operation = "Unisolate"
			if strings.HasSuffix(r.URL.Path, "/isolate") {
				operation = "Isolate"
				if body["IsolationType"] != "Full" {
					t.Error("missing full isolation")
				}
			} else if _, present := body["IsolationType"]; present {
				t.Error("isolation mode sent on release")
			}
			if ambiguous {
				w.WriteHeader(503)
				w.Write([]byte(syntheticSecret))
				return
			}
			w.WriteHeader(201)
			status := "Pending"
			if operation == "Unisolate" {
				status = "Succeeded"
			}
			json.NewEncoder(w).Encode(defender.Action{ID: action, Machine: device, Type: operation, Status: status, Comment: marker})
		case r.URL.Path == "/api/machineactions/"+action && r.Method == "GET":
			json.NewEncoder(w).Encode(defender.Action{ID: action, Machine: device, Type: operation, Status: "Succeeded", Comment: marker})
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	local, _ := url.Parse(s.URL)
	b := homeBackend(t, t.TempDir(), nil)
	b.env.lookupEnv = func(k string) string {
		return map[string]string{"OMAMORI_MDE_TENANT_ID": tenant, "OMAMORI_MDE_CLIENT_ID": app, "OMAMORI_MDE_CLIENT_SECRET": syntheticSecret}[k]
	}
	b.defenderTransport = mdeRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "login.microsoftonline.com" && req.URL.Host != "api.security.microsoft.com" {
			return nil, errors.New("unexpected host")
		}
		copy := req.Clone(req.Context())
		copy.URL.Scheme, copy.URL.Host = local.Scheme, local.Host
		return s.Client().Transport.RoundTrip(copy)
	})
	_, c := runPlan(t, b, tui.Setup{Task: tui.TaskResponse, Options: tui.Options{Case: tui.CaseOptions{Action: "create", Title: "Unit test"}}})
	input := tui.DefenderOptions{Action: "isolate", CaseID: c.CaseID, Device: device, Reason: "Contact 03-1234-5678"}
	setup := func(in tui.DefenderOptions) tui.Setup {
		return tui.Setup{Task: tui.TaskContainment, Options: tui.Options{Defender: in}}
	}
	plan, err := b.Prepare(setup(input))
	if err != nil || plan.Local || plan.ConfirmAction == "" || !strings.Contains(plan.Summary, device) || strings.Contains(plan.Summary, "03-1234-5678") {
		t.Fatal("incorrect action preview", err, plan.Summary)
	}
	if _, err = plan.Run(context.Background(), nil); !errors.Is(err, taskrun.ErrNotConfirmed) {
		t.Fatalf("unconfirmed action: %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("contacted provider before confirmation: %d", requests.Load())
	}
	plan.Confirm()
	done, err := plan.Run(context.Background(), nil)
	if err != nil || !done.Complete || !strings.Contains(done.Report, "Succeeded") || posts.Load() != 1 {
		t.Fatal(done, err)
	}
	input.Action = "release"
	_, release := runPlan(t, b, setup(input))
	if !release.Complete || !strings.Contains(release.Report, "Unisolate") || posts.Load() != 2 {
		t.Fatal(release)
	}
	mu.Lock()
	ambiguous = true
	mu.Unlock()
	input.Action = "isolate"
	_, unknown := runPlan(t, b, setup(input))
	if unknown.Complete || !strings.Contains(unknown.Report, "Unknown") || posts.Load() != 3 || strings.Contains(unknown.Report, syntheticSecret) {
		t.Fatal(unknown)
	}
	duplicate, err := b.Prepare(setup(input))
	if err != nil {
		t.Fatal(err)
	}
	duplicate.Confirm()
	if _, err := duplicate.Run(context.Background(), nil); err == nil || posts.Load() != 3 {
		t.Fatalf("duplicate POST: %d, %v", posts.Load(), err)
	}
	cfg, _ := (storageFlags{}).config(b.storageEnv())
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	receipts, err := db.CaseReceipts(context.Background(), c.CaseID, 10, 0)
	db.Close()
	if err != nil || len(receipts) != 3 {
		t.Fatal(len(receipts), err)
	}
	refresh := tui.DefenderOptions{Action: "refresh", CaseID: c.CaseID, Receipt: receipts[0].ID, ProviderID: action}
	mu.Lock()
	saved := marker
	marker = "another operator"
	mu.Unlock()
	mismatch, err := b.Prepare(setup(refresh))
	if err != nil {
		t.Fatal(err)
	}
	mismatch.Confirm()
	if _, err := mismatch.Run(context.Background(), nil); err == nil {
		t.Fatal("foreign action used as a receipt")
	}
	mu.Lock()
	marker = saved
	mu.Unlock()
	_, recovered := runPlan(t, b, setup(refresh))
	if !recovered.Complete || !strings.Contains(recovered.Report, "Succeeded") || posts.Load() != 3 {
		t.Fatal(recovered)
	}
	_, opened := runPlan(t, b, tui.Setup{Task: tui.TaskResponse, Options: tui.Options{Case: tui.CaseOptions{Action: "open", ID: c.CaseID}}})
	if !strings.Contains(opened.Report, "Device response timeline") || !strings.Contains(opened.Report, receipts[0].ID) || strings.Contains(opened.Report, syntheticToken) || strings.Contains(opened.Report, syntheticSecret) {
		t.Fatal(opened.Report)
	}
}

func TestManualReconciliationStaysLocalAndPreservesOriginalIntent(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	_, c := runPlan(t, b, tui.Setup{Task: tui.TaskResponse, Options: tui.Options{Case: tui.CaseOptions{Action: "create", Title: "Recovery"}}})
	cfg, _ := (storageFlags{}).config(b.storageEnv())
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, err := db.ReserveReceipt(context.Background(), c.CaseID, "tenant", "one-device", "Isolate", "Original reason")
	if err != nil {
		t.Fatal(err)
	}
	setup := tui.Setup{Task: tui.TaskContainment, Options: tui.Options{Defender: tui.DefenderOptions{Action: "resolve", CaseID: c.CaseID, Receipt: r.ID, Reason: "Operator verified that no outstanding request remains in Action Center."}}}
	plan, err := b.Prepare(setup)
	if err != nil {
		t.Fatal(err)
	}
	plan.Confirm()
	if _, err := plan.Run(context.Background(), nil); err == nil {
		t.Fatal("an in-flight submission was closed")
	}
	if _, err := db.UpdateReceipt(context.Background(), r, "Unknown", "", "Unconfirmed"); err != nil {
		t.Fatal(err)
	}
	plan, closed := runPlan(t, b, setup)
	if !plan.Local || plan.ConfirmAction == "" || !closed.Complete || !strings.Contains(closed.Report, "Reconciled") || !strings.Contains(closed.Report, "Original reason") || !strings.Contains(closed.Report, "Operator verified") {
		t.Fatal(closed)
	}
	if _, err := db.ReserveReceipt(context.Background(), c.CaseID, "tenant", "one-device", "Unisolate", "Verified"); err != nil {
		t.Fatal(err)
	}
}
