# Omamori on a fresh host

From this checkout, build with `go build -o ./omamori ./cmd/omamori` and open `./omamori ui`.
**Host SIEM** is the first entry. Use **Set up native collection**, choose startup scope, and review
the account, managed copy of the executable, service definition and SQLite destination. After setup,
Omamori reads the native system log, normalizes events, evaluates its local rules and writes linked
alerts. Closing the TUI leaves the service running. No third-party sensor, API key or log export is
required for intake and deterministic detection. [Installation and lifecycle](native-service.md) · [Operating-system coverage](native-telemetry.md)

## Verify your installation

1. Open **Collector status and available sources**. Check the supervisor state and startup setting.
   The source probe describes access from the current session. The last collector report describes
   the service account's actual read coverage and heartbeat.
2. Open **Recent host events**. On Linux with SSH enabled, perform an ordinary SSH login from another
   terminal. Look for the authentication event, user, source address and recorded timestamp.
   On macOS, the source is the retained unified log of the selected security processes.
3. Close the TUI and reopen it. Return to recent events, or open **Hunts & intelligence** and search
   for source `journal` or `macos`. If you need evidence before login on a server, install the
   **System** scope. **User** scope normally resumes at login.
4. Use **Recent host alerts** to inspect rule matches. A successful login alone can be useful
   searchable evidence without meeting an alert threshold.

The command equivalents are `siem discover`, `siem status --scope user|system`, `siem events` and
`siem alerts`. To test a single local batch in an isolated store:

```sh
demo_store=$(mktemp -d)
./omamori siem collect --once --db "$demo_store/native.sqlite"
./omamori siem events --db "$demo_store/native.sqlite"
```

## What happens continuously

Collection starts with the preceding minute on a new store and resumes from its native position on
subsequent launches. Events, their rule matches, links and the next cursor commit in one transaction.
A stream belongs to a hostname and native source in one database. Its stable run ID supports hunts and case timelines across restarts. Renaming the machine starts a new stream, and the previous stream remains searchable. SQLite is local to
the collector; the application also supports server databases for its other investigation workflows.

The host profile selects relevant built-in SSH and system rules on Linux, or SSH and macOS-specific
rules on a Mac. Evaluating a correlation can use up to 4,096 earlier rule-candidate events around a
new batch, with two hours of context in either direction. The status counts windows that hit the
limit. Routine noncandidate events are still searchable. Alerts preserve the rule digest and
the event IDs available at their detection threshold. Each native read also reports skips and
possible source gaps. An unavailable or permission-limited log, a long outage or a full store
can limit coverage.

## Storage and automatic retention

Open **Host SIEM → Storage & retention**. **Storage status** shows active SQLite usage, searchable
records and the applied policy. **Preview automatic cleanup** samples eligible records. Choose
**Save automatic retention**, set a target age and confirm with **Ctrl+Y**. The collector applies
the saved revision while the TUI is closed. **Turn off automatic retention** returns to manual
cleanup. **Prune by age** still has a preview and its own confirmation.

The default target age is 24 hours once you enable automatic retention. At 3.5 GiB the collector
reclaims space toward 3.25 GiB, oldest eligible records first within each tier. Pressure cleanup can
shorten the available history. The latest 15 minutes of the collected stream, the most recent
26 hours of rule inputs, and every alert and its linked evidence are protected. The policy applies
to this host's native stream. Imported runs and separate sensor evidence have independent lifecycles.

On macOS, **Group two known syspolicyd messages** keeps one original observation for each exact
set of fields per five-minute window. The group records the total and time range. It recognizes
`Unable to initialize qtn_proc: 3` and `dispatch_mig_server returned 268435459` from the unified
log. Rule input and alert-linked records keep their individual rows. Automatic cleanup first
expires eligible ungrouped copies of those messages after one hour of collected history.
**Keep individual events** turns off this special handling.

The 4 GiB limit includes used SQLite pages and the WAL. SQLite can reuse space reclaimed inside
the database file, so the file's allocated size can stay near 4 GiB. Collection pauses if the
cap is reached with only protected or recent evidence eligible to remain, or if a SQLite reader
pins the WAL. A separate floor requires 256 MiB of free filesystem space. [Storage](storage.md)

## Use AI with native evidence

**AI monitor** runs as a standard background worker in the installed collector. It reviews streams
of native observations, files checked hypotheses in the inbox and can notify you with the TUI closed.
Use **a** on the home screen to inspect health, coverage, original evidence and delivery status.
[Continuous AI monitoring](continuous-ai.md)

**Host SIEM → Review host alerts with AI** uses up to 25 stored alerts from the last 24 hours and
their sampled evidence. The preview shows the sanitized request and scope before a provider can
receive it. A quiet window returns a local summary. The review writes a local mapping back to the
original stored alert and event IDs.

In **Rules & validation → Rule draft**, select native host events to draft from stored examples.
The review and tests produce a candidate `rule.yml`. In **Host detection rules**, select **Enable**
and the reviewed file. Read the rule name, level and SHA-256 before confirming. Custom activations
require a named single-event rule with passing positive and negative tests. Omamori stores a copy
of the approved YAML in the private profile beside the database; edits to the draft file do not
change the installed rule. The collector checks for changes every 15 seconds. Compare the configured
digest with **Applied rules** in status. A profile that fails validation leaves the last verified
profile in use. On a cold start the fallback is the OS-specific built-in profile.

**Sensor watch** remains available for optional Suricata or Wazuh logs. It has its own checkpoint
and session lifetime. [TUI workspaces and search](home-workspaces.md)

## Acceptance checks for this checkout

On a disposable Debian 13 arm64 guest with systemd and OpenSSH, a boot-scope install started
Omamori under the installing account. A normal SSH login appeared in the zero-folder TUI with
its account, source address and OS timestamp while collection ran independently. After the
guest rebooted, the service resumed and captured another login. Creating a test account also
produced a native account-creation alert with a link to its journal entry. A second installation
with a custom SQLite destination verified discovery of that store from a fresh terminal.

On macOS, a foreground native collector read a real 256-event batch directly into temporary
SQLite. LaunchAgent and LaunchDaemon lifecycle tests used isolated supervisor fixtures and
Apple plist validation. AI review and drafting used a test provider or recording. The TUI was
driven in real terminals at 80×24 and 46×16.
