# An investigation in the TUI

The files in `testdata/fixtures/tool-exports` are synthetic. From the repository root, start the checkout with a separate SQLite database for the walkthrough.

```sh
demo_store=$(mktemp -d)
OMAMORI_DB_DRIVER=sqlite OMAMORI_DB_DSN="$demo_store/cases.sqlite" \
  go run ./cmd/omamori ui ./testdata/fixtures/tool-exports
```

Press `/` on the home menu to find an action. Tab moves between fields. The left and right arrows change choices. Press Enter to preview the work and destination. After a run, press `r` for the full-screen report and Enter to return to the menu.

## 1. Watch a sensor and save a hunt

Open **Sensor watch**, select Suricata EVE, enter `eve.jsonl` and confirm. Wait for one event and one alert, then press Esc. Collection continues while you investigate.

In **Hunt stored evidence**, choose alerts, enter `suricata` as the source, and leave the time fields empty to include the dated fixture. Enter `Demo sensor alerts` in **Save these filters as** and write the hypothesis you want to test. Run it. In **Saved hunts**, choose **Run a saved hunt** and enter the saved name. For ongoing investigations, a rolling hour, day or week is recalculated each time the hunt runs. Return to **Sensor watch** and press `s` to stop. The checkpoint persists across sessions. [Sensor controls and rotation behavior](sensor-watch.md)

## 2. Assign a finding and verify the follow-up

In **Patch verification**, choose **Track open baseline findings**. Use `host-a` for the asset, enter an owner and a due date, and choose `trivy.json` as the baseline. To track just the sample package, enter `sample` as the package filter. Copy the tracking run ID from the result.

Choose **Verify a tracked baseline**, enter that ID and the original baseline path, and use `patch-followup.json` as the follow-up. The fixture shows the package moving from 1.0 to the listed fix, 1.1. The evidence rows identify the exact JSON entries used for the decision. You can search the saved reviews by asset, owner, due date, package, vulnerability or state.

Include the package inventory in Trivy exports for verification. A vulnerability disappearing from the second report is insufficient evidence of a patch. Missing targets, missing packages, ambiguous instances and unrecognized versions require further review. Verification records what the scanner observed. Applying patches remains the responsibility of the asset owner. [Trivy reporting](https://trivy.dev/docs/latest/configuration/reporting/)

## 3. Contain a device from a case

Open **Incident cases** to create or select the owning case. **Defender containment** can show historical receipts using only the configured database. Device lookup, isolation, release and provider status refresh require your own Microsoft Defender for Endpoint integration. Open **Settings → Configure Defender connection for this session** to enter session credentials, or configure the environment variables in the setup guide.

For a live action, enter the case ID, a single Defender machine ID and a reason. Review the tenant, device and operation, then use Ctrl+Y to submit. An action receipt can stay pending after you return to the menu. If dispatch is uncertain, use the receipt to reconcile against Defender Action Center before making another decision. The synthetic fixtures have no associated device. [Defender setup, permissions and recovery](defender.md)

## 4. Pivot from intelligence to sandbox behavior

Filter the home menu for `STIX`, open **Review tool exports**, enter `intel.stix.json` and enable **Store the run**. Repeat with `MISP` and `intel.misp.json`, then `CAPE` and `sandbox.json`. Each import shows the source file hash, retained rows and their JSON references. The sample digest inside the sandbox report identifies the analyzed file. The hash printed for the report file itself identifies the JSON export.

Open **Investigate file hash** and enter the sample digest below. The source counts show where a digest appears even when one sandbox produces many rows. Leave the source filter empty to search across sources, or enter a name such as `stix` or `sandbox`. The results connect the two intelligence records with the reported process, network and signature evidence. Use the run and alert IDs in **Incident cases → Link a stored alert** to attach a signature and its underlying evidence.

```text
e8dfffed5679f33a33d46b324ce72d74a9ac141eb7b8ca3d0835f6793676da53
```

**Indicator validity.** Detect and Forensics accept the same MISP/STIX file in their indicator-list field. That field uses ordinary paths, including absolute paths and `~/`. Review tool exports uses paths relative to the selected evidence folder. MISP import supports event JSON and event arrays in a `response` wrapper, including object attributes. Supported MISP source and destination IPs can be addresses or CIDRs. Each matches its corresponding structured endpoint. Domains, hostnames, SHA-256 and filename/SHA-256 pairs are also supported. Deleted attributes and attributes with IDS disabled stay out of matching. A MISP type-2 sighting ends validity at its date; the earliest supplied expiration governs. Ordinary sightings and last-seen timestamps describe observations.

STIX 2.1 import supports individual equality patterns for IPv4, IPv6, domain-name values and file SHA-256. The latest supplied revision of each indicator governs eligibility. Revoked, future and expired indicators are excluded from detection. Unsupported patterns count toward the import’s coverage summary. A local RFC3339 expiry can cap a feed’s validity, including a MISP snapshot without an end date. Each stored record distinguishes the source expiry, any local cutoff and the effective expiry. Its saved status reflects the time of that review. [STIX 2.1 specification](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) · [MISP core format](https://www.misp-standard.org/rfc/misp-standard-core.html)

**Sandbox evidence.** The importer reads selected sections of a saved CAPE/Cuckoo report with a valid target-file SHA-256. Reported signatures retain scanner severity and enter the case workflow as informational observations. Missing completion information or incomplete telemetry is surfaced in the result. The importer reads JSON locally. [CAPE analysis results](https://capev2.readthedocs.io/en/latest/usage/results.html)
