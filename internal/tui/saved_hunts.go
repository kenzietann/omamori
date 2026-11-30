package tui

var savedHuntMode = formField{key: "savedMode", label: "Action", choices: []choice{{"search", "Search events or alerts"}, {"list", "List saved hunts"}, {"run", "Run a saved hunt"}, {"remove", "Remove a saved hunt"}}}

func savedHuntFields(mode string) []formField {
	fields := []formField{savedHuntMode}
	if mode != "list" {
		fields = append(fields, formField{key: "savedName", label: "Name from the saved hunts list", limit: 80, required: "Enter a saved hunt name."})
	}
	if mode != "remove" {
		fields = append(fields, formField{key: "huntPage", label: "Results page (starts at 1)", limit: 5})
	}
	return fields
}
