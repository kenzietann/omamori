# Terminal workspaces

Start `omamori ui` for the current host. **Host SIEM** is the first entry and works without a selected evidence folder. The home status line checks collection in the background when you open the TUI or return to the workspace. Open Host SIEM and use Left/Right on **Action** to choose setup, status, recent events, recent alerts, AI review, retention or a service operation. **Automatic** scope uses the installed service when possible. Explicit user and system scopes are available for managing collection at login or boot. The preview shows the paths, account and operation before a service change. [Native service lifecycle](native-service.md)

| Workspace | Actions |
|---|---|
| **Cases & response** | Defender containment, incident cases, patch verification |
| **Evidence analysis** | Choose an evidence folder, detect logs and captures, check exposure, inspect host artifacts, triage SSH logs, review tool exports, watch a sensor file, verify hashes |
| **Hunts & intelligence** | Browse the dashboard, CISA KEV catalog, hunts, file-hash investigations and stored runs |
| **Rules & validation** | ATT&CK rule coverage, attack lab, host detection rules, demo data and rule drafting |

Use Up/Down to select and Enter to open. Esc returns to the workspace you were using. Settings and Quit remain at the end of the home menu.

Press **/** from home or a workspace to find an action across the whole application. Type `Trivy`, `STIX`, `CAPE` or another supported tool name and open **Review tool exports** to select its importer. Direct searches for `Analyze`, `Forensics + AI review`, `Saved hunts` and `Review host alerts with AI` still open those modes.

## AI monitor

Host SIEM starts continuous local AI analysis with collection. By default the service looks for an installed Ollama model on the host. The home screen shows the AI worker state and unread count. Press **a** for its inbox, or choose **Continuous AI monitor and findings** in Host SIEM. The inbox keeps native rule matches and AI hypotheses distinctly labelled. Rule signals can appear while the model is unavailable.

| Key | In the AI monitor |
|---|---|
| Up/Down, Enter | Select and read a finding’s reason, origin, delivery state and linked evidence |
| **a** on a finding | Acknowledge the finding in the store |
| **l** on a finding | Open the case attachment form with its run and alert IDs already filled |
| **i** in the inbox | Read service status, review coverage, pending work and retry details |
| **c** | Configure the service model, budgets and notification thresholds, pause or resume |
| Left/Right, **r**, Esc | Page through findings, refresh, or go back |

**Configure continuous analysis** defaults to local Ollama, model `auto`, 12 model requests per hour, 384 output tokens per request, a shared 120,000-token daily allowance and medium-or-higher desktop notifications. Choose **Set a service API key** to enter a cloud credential in the masked editor. Cloud monitoring uses a separate **Ctrl+Y** confirmation identifying the destination, model, limits and recurring sanitized host data. The service can then process eligible new evidence without per-batch prompts. **Pause AI monitoring** keeps rule collection and the inbox available.

**Set an HTTPS notification hook** accepts the full URL only in a masked field. Its confirmation shows the destination host and the generic count/severity notice scope. Esc cancels. Ctrl+Y saves the URL for the collector. Finding details and host evidence stay in the inbox.

## Combined workflows

- **Detect** and **Forensics** each have an **Analysis mode** selector. Local mode uses rules. AI review uses the provider and confirmation workflow, with its own recording and review fields.
- **Hunt stored evidence** opens on **Search events or alerts**. Change **Action** to list or run saved hunts or remove a saved definition.
- **Rule draft** can use stored native events or a folder of exported logs. When working without a folder it starts on native host events. Use the event IDs shown by Host SIEM or a hunt as examples. Review the generated rule before enabling it under **Host detection rules**.
- **Patch verification** combines baseline assignment, verification, export comparison and history. You can browse its stored history without supplying a folder.
- **Host SIEM → Review host alerts with AI** checks the local store first. A quiet host shows a local summary. For an alertful host, the review selects up to 25 recent alerts in the previous 24 hours and samples up to eight linked events per alert. The UI shows the provider request before you confirm. The report and `host-evidence.json` retain the stored run, alert and event references.

## Evidence folders and controls

Use **Evidence analysis → Choose evidence folder** to switch folders in the running TUI. File-based actions can also prompt for a folder and return you to the chosen workflow. Type a path or paste it; Ctrl+U clears the input. Tab or Up/Down moves between form fields. Left/Right changes a choice. Enter opens the preview. After a run, `r` opens the report reader and Enter returns to the menu.

The grouped home, folder selection and native review's empty-store path were exercised in the built TUI at 80×24 and 46×16. Both sizes displayed all seven home entries. Native rule drafting opened on host evidence without a folder, activating a synthetic rule exposed its YAML with `d`, required Ctrl+Y, and added it to a private profile whose rule list was checked before disabling it. The selected evidence folder survived searches and mode changes. Retention opened in preview mode. Global search and mode selection also have keyboard-driven regression tests.
