package tui

type DefenderOptions struct{ Action, CaseID, Device, Reason, Receipt, ProviderID, Page string }

var (
	defenderAction = formField{key: "defenderAction", label: "Device response", choices: []choice{
		{"history", "Case action receipts"}, {"lookup", "Look up a device by Defender ID"}, {"isolate", "Isolate one managed device"},
		{"release", "Release one device from isolation"}, {"refresh", "Refresh a receipt in Defender"}, {"resolve", "Record manual reconciliation"},
	}}
	defenderDevice  = formField{key: "defenderDevice", label: "Defender machine ID (from the device page)", limit: 80, required: "Enter the exact Defender machine ID."}
	defenderReason  = formField{key: "defenderReason", label: "Reason for the device action (sent to Defender)", limit: 400, required: "Enter a reason for this action."}
	defenderReceipt = formField{key: "defenderReceipt", label: "Omamori receipt ID (act_…)", limit: 80, required: "Enter a receipt ID."}
	defenderFields  = map[string][]formField{
		"history": {caseID, casePage}, "lookup": {defenderDevice},
		"isolate": {caseID, defenderDevice, defenderReason}, "release": {caseID, defenderDevice, defenderReason},
		"refresh": {caseID, defenderReceipt, {key: "defenderProviderID", label: "Action Center GUID (needed only if the receipt has none)", limit: 36}},
		"resolve": {caseID, defenderReceipt, {key: "defenderResolution", label: "What you verified in Defender Action Center", limit: 400, required: "Record what you verified independently."}},
	}
)

func (m Model) defenderOptions() DefenderOptions {
	if m.task != TaskContainment {
		return DefenderOptions{}
	}
	reason := m.formValue("defenderReason")
	if m.formValue("defenderAction") == "resolve" {
		reason = m.formValue("defenderResolution")
	}
	return DefenderOptions{Action: m.formValue("defenderAction"), CaseID: m.formValue("caseID"), Device: m.formValue("defenderDevice"), Reason: reason, Receipt: m.formValue("defenderReceipt"), ProviderID: m.formValue("defenderProviderID"), Page: m.formValue("casePage")}
}
