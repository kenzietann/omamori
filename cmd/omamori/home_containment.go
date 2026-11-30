package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/defender"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

const defenderTitle = "Defender containment"

// Resolve the chosen credential only when the confirmed operation begins. A
// pending plan holds the public IDs and can never fall back to a different connection.
func (b backend) defenderClient(source, tenant, app string) (*defender.Client, error) {
	if source == "session" && b.defenderSession != nil {
		s := b.defenderSession
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.secret) > 0 && s.tenant == tenant && s.app == app {
			return defender.New(tenant, app, string(s.secret), b.defenderTransport)
		}
	}
	if source == "environment" {
		if env := b.storageEnv().lookupEnv; env != nil && env("OMAMORI_MDE_TENANT_ID") == tenant && env("OMAMORI_MDE_CLIENT_ID") == app {
			return defender.New(tenant, app, env("OMAMORI_MDE_CLIENT_SECRET"), b.defenderTransport)
		}
	}
	return nil, errors.New("the Defender connection changed. Open its preview again")
}

func (b backend) prepareContainment(input tui.DefenderOptions) (tui.Plan, error) {
	if input.Action != "lookup" && input.CaseID == "" {
		return tui.Plan{}, errors.New("enter the owning case ID from Incident cases")
	}
	switch input.Action {
	case "", "history":
		page, err := resultsPage(input.Page)
		if err != nil {
			return tui.Plan{}, err
		}
		return b.prepareStorePlan(defenderTitle, "Read the saved Defender receipts for case "+input.CaseID+".", false, func(ctx context.Context, db *store.DB) (tui.Result, error) {
			if _, err := db.GetCase(ctx, input.CaseID); err != nil {
				return tui.Result{}, err
			}
			return containmentHistory(ctx, db, input.CaseID, page)
		})
	case "resolve":
		if input.Receipt == "" || strings.TrimSpace(input.Reason) == "" {
			return tui.Plan{}, errors.New("enter the receipt and the result of your Action Center review")
		}
		summary := "Close an unconfirmed receipt after independent verification in Defender Action Center.\nCase: " + input.CaseID + "\nReceipt: " + input.Receipt + "\nVerification: " + cleanLine(exportText("", input.Reason))
		plan, err := b.prepareStorePlan(defenderTitle, summary, false, func(ctx context.Context, db *store.DB) (tui.Result, error) {
			r, err := db.GetReceipt(ctx, input.CaseID, input.Receipt)
			if err != nil {
				return tui.Result{}, err
			}
			if r.ProviderID != "" || r.State != "Unknown" && (r.State != "Submitting" || time.Since(r.Created) < time.Minute) {
				return tui.Result{}, errors.New("only an unresolved submission with no provider action ID can be reconciled; allow an in-flight submission one minute to finish")
			}
			r, err = db.UpdateReceipt(ctx, r, "Reconciled", "", singleLine(exportText("", input.Reason)))
			if err != nil {
				return tui.Result{}, err
			}
			return receiptResult(r), nil
		})
		plan.ConfirmAction = "record reconciliation"
		return plan, err
	case "lookup", "isolate", "release":
		if !defender.ValidMachine(input.Device) {
			return tui.Plan{}, errors.New("enter exactly one Defender machine ID from the device page")
		}
		if input.Action != "lookup" && strings.TrimSpace(input.Reason) == "" {
			return tui.Plan{}, errors.New("enter a reason to send to Defender")
		}
	case "refresh":
		if input.Receipt == "" || input.ProviderID != "" && !defender.ValidAction(input.ProviderID) {
			return tui.Plan{}, errors.New("enter a receipt ID and, for an unconfirmed submission, its Action Center GUID")
		}
	default:
		return tui.Plan{}, errors.New("choose a Defender action")
	}
	source, tenant, app := b.DefenderConnection()
	if source == "not configured" {
		return tui.Plan{}, errors.New("open Settings → Configure Defender connection, or set OMAMORI_MDE_TENANT_ID, OMAMORI_MDE_CLIENT_ID and OMAMORI_MDE_CLIENT_SECRET before starting")
	}

	if input.Action == "lookup" {
		plan := localHomePlan(defenderTitle, "Read device "+input.Device+" in Defender tenant "+tenant+".", func(ctx context.Context) (tui.Result, error) {
			ctx, stop := context.WithTimeout(ctx, 25*time.Second)
			defer stop()
			client, err := b.defenderClient(source, tenant, app)
			if err != nil {
				return tui.Result{}, err
			}
			session, err := client.Authenticate(ctx)
			if err != nil {
				return tui.Result{}, err
			}
			m, err := session.Machine(ctx, input.Device)
			if err != nil {
				return tui.Result{}, err
			}
			return tui.Result{Complete: true, Report: fmt.Sprintf("# Defender device\n\nMachine ID: %s\nDNS name: %s\nOS: %s\nOnboarding: %s", m.ID, singleLine(m.Name), singleLine(m.OS), singleLine(m.Onboarding))}, nil
		})
		plan.Local = false
		plan.ConsentText = "Read one device from Microsoft Defender for Endpoint."
		return plan, nil
	}
	op := "Isolate"
	if input.Action == "release" {
		op = "Unisolate"
	}
	reason := cleanLine(exportText("", strings.TrimSpace(input.Reason)))
	summary := fmt.Sprintf("Action: %s\nDevice: %s\nReason: %s\nCase: %s\nDefender tenant: %s", op, input.Device, reason, input.CaseID, tenant)
	if input.Action == "refresh" {
		summary = "Read the latest Defender action status.\nCase: " + input.CaseID + "\nReceipt: " + input.Receipt + "\nTenant: " + tenant
	}
	plan, err := b.prepareStoreProgressPlan(defenderTitle, summary, false, func(ctx context.Context, db *store.DB, step func(string)) (tui.Result, error) {
		ctx, stop := context.WithTimeout(ctx, 40*time.Second)
		defer stop()
		client, err := b.defenderClient(source, tenant, app)
		if err != nil {
			return tui.Result{}, err
		}
		if step == nil {
			step = func(string) {}
		}
		if input.Action == "refresh" {
			return refreshContainment(ctx, db, client, input, step)
		}
		if _, err := db.GetCase(ctx, input.CaseID); err != nil {
			return tui.Result{}, err
		}
		step("Authenticating with Microsoft Entra ID")
		session, err := client.Authenticate(ctx)
		if err != nil {
			return tui.Result{}, err
		}
		step("Checking the selected Defender device")
		m, err := session.Machine(ctx, input.Device)
		if err != nil {
			return tui.Result{}, err
		}
		if op == "Isolate" && !strings.EqualFold(m.Onboarding, "Onboarded") {
			return tui.Result{}, errors.New("Defender did not report this device as onboarded. Check the device record before submitting")
		}
		r, err := db.ReserveReceipt(ctx, input.CaseID, client.Tenant, strings.ToLower(input.Device), op, reason)
		if err != nil {
			return tui.Result{}, err
		}
		step("Saved receipt " + r.ID + ". Submitting " + op + " to Defender for " + singleLine(m.Name))
		marker := "[Omamori " + r.ID + "]"
		a, submitErr := session.Submit(ctx, r.Device, op, r.Reason+" "+marker)
		state, providerID, detail := "Unknown", "", "Delivery could not be verified. Search Defender Action Center for "+marker+" before issuing another action."
		if submitErr != nil && defender.Rejected(submitErr) {
			state, detail = "Rejected", submitErr.Error()
		} else if submitErr == nil && a.Matches(r.Device, op) && strings.Contains(a.Comment, marker) {
			state, providerID, detail = a.Status, a.ID, "Defender accepted the request."
		}
		// Once the POST has left this process, preserve its receipt even if the operator leaves the screen.
		save, finish := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
		r, err = db.UpdateReceipt(save, r, state, providerID, detail)
		finish()
		if err != nil {
			return tui.Result{}, fmt.Errorf("receipt %s could not be updated. Check Action Center for %s and refresh the receipt", r.ID, marker)
		}
		step("Defender receipt " + r.ID + " · " + r.State)
		if providerID == "" || store.ContainmentTerminal(r.State) {
			return receiptResult(r), nil
		}
		return pollContainment(ctx, db, session, r, step)
	})
	if err != nil {
		return tui.Plan{}, err
	}
	plan.Local = false
	if input.Action == "refresh" {
		plan.ConsentText = "Read action status from Defender and update the case receipt."
	} else {
		plan.ConfirmAction = input.Action + " device"
		plan.ConsentText = "Send a single device action and its reason to Microsoft Defender for Endpoint."
	}
	return plan, nil
}

func refreshContainment(ctx context.Context, db *store.DB, client *defender.Client, input tui.DefenderOptions, step func(string)) (tui.Result, error) {
	r, err := db.GetReceipt(ctx, input.CaseID, input.Receipt)
	if err != nil {
		return tui.Result{}, err
	}
	if r.Tenant != client.Tenant {
		return tui.Result{}, errors.New("the receipt belongs to another Defender tenant")
	}
	if store.ContainmentTerminal(r.State) {
		return receiptResult(r), nil
	}
	id := r.ProviderID
	if id == "" {
		id = input.ProviderID
	}
	if id == "" {
		return tui.Result{}, errors.New("find the matching action in Defender Action Center and enter its GUID. The receipt remains unresolved")
	}
	if r.ProviderID != "" && input.ProviderID != "" && !strings.EqualFold(id, input.ProviderID) {
		return tui.Result{}, errors.New("the action GUID differs from the saved receipt")
	}
	s, err := client.Authenticate(ctx)
	if err != nil {
		return tui.Result{}, err
	}
	a, err := s.Action(ctx, id)
	if err != nil {
		return tui.Result{}, err
	}
	if !a.Matches(r.Device, r.Operation) || !strings.Contains(a.Comment, "[Omamori "+r.ID+"]") {
		return tui.Result{}, errors.New("the provider action did not match the receipt's device, operation and correlation marker")
	}
	r, err = saveVerifiedStatus(ctx, db, r, a)
	if err != nil {
		return tui.Result{}, err
	}
	step("Defender reports " + r.State)
	if store.ContainmentTerminal(r.State) {
		return receiptResult(r), nil
	}
	return pollContainment(ctx, db, s, r, step)
}

func pollContainment(ctx context.Context, db *store.DB, s *defender.Session, r store.ContainmentReceipt, step func(string)) (tui.Result, error) {
	for attempt := 0; attempt < 3; attempt++ {
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return receiptResult(r), nil
		case <-timer.C:
		}
		a, err := s.Action(ctx, r.ProviderID)
		if err != nil {
			result := receiptResult(r)
			result.Report += "\nStatus refresh paused: " + err.Error() + ". Use Refresh a receipt to check again."
			return result, nil
		}
		if !a.Matches(r.Device, r.Operation) {
			return tui.Result{}, errors.New("the status response did not match this device and operation")
		}
		if a.Status != r.State {
			r, err = saveVerifiedStatus(ctx, db, r, a)
			if err != nil {
				return tui.Result{}, err
			}
		}
		step("Defender status · " + a.Status)
		if store.ContainmentTerminal(r.State) {
			break
		}
	}
	return receiptResult(r), nil
}

// A second analyst may already have recorded a newer observation while this poll was in flight.
func saveVerifiedStatus(ctx context.Context, db *store.DB, r store.ContainmentReceipt, a defender.Action) (store.ContainmentReceipt, error) {
	updated, err := db.UpdateReceipt(ctx, r, a.Status, a.ID, "Status verified with Defender.")
	if errors.Is(err, store.ErrConflict) {
		return db.GetReceipt(ctx, r.CaseID, r.ID)
	}
	return updated, err
}

func receiptText(r store.ContainmentReceipt) string {
	text := fmt.Sprintf("%s  %s · %s\n  Device %s · Tenant %s\n  Receipt %s · Case %s\n  Reason: %s", r.Created.Format(time.RFC3339), r.Operation, r.State, r.Device, r.Tenant, r.ID, r.CaseID, singleLine(r.Reason))
	if r.ProviderID != "" {
		text += "\n  Defender action " + r.ProviderID
	}
	if r.Detail != "" {
		text += "\n  " + r.Updated.Format(time.RFC3339) + "  " + singleLine(r.Detail)
	}
	return text
}
func receiptResult(r store.ContainmentReceipt) tui.Result {
	text := "# Defender action receipt\n\n" + receiptText(r)
	if r.State == "Pending" || r.State == "InProgress" {
		text += "\n\nDefender is still processing this action. Choose Refresh a receipt to check again."
	}
	return tui.Result{CaseID: r.CaseID, ReceiptID: r.ID, Complete: r.State == "Succeeded" || r.State == "Reconciled", Report: text}
}
func containmentHistory(ctx context.Context, db *store.DB, id string, page int) (tui.Result, error) {
	rows, err := db.CaseReceipts(ctx, id, casePageSize+1, (page-1)*casePageSize)
	if err != nil {
		return tui.Result{}, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# Defender action receipts · page %d\n", page)
	for _, r := range rows[:min(casePageSize, len(rows))] {
		out.WriteString("\n" + receiptText(r) + "\n")
	}
	if len(rows) == 0 {
		out.WriteString("\nNo device actions on this page.")
	}
	if len(rows) > casePageSize {
		fmt.Fprintf(&out, "\nContinue on page %d.", page+1)
	}
	return tui.Result{Complete: true, Report: out.String()}, nil
}
