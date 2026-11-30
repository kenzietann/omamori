# Continuous AI monitoring

When the installed native collector runs, Omamori starts a background AI analyst alongside its rule
engine. The worker groups new native events in SQLite and escalates changes in behavior, including changes without a rule match. It can also triage eligible sensor alerts and saved investigations. The TUI can close, and a slow or unavailable model leaves collection and rule alerts running.

## Open the inbox

Press **a** at home. The status shows the configured provider, actual resolved model when available,
queued evidence, the last completed review and coverage. Find both **AI hypothesis** and **Rule
match** entries here. Open a finding to inspect its evidence and notification status. Acknowledge a
reviewed finding, or use the case-link action to preserve it with its original events. Reading a
finding leaves it unread until you acknowledge it.

New local policies allow 12 calls per rolling hour, 384 output tokens per call and 120,000 combined input and output tokens per UTC day. A new cloud configuration starts at 4 calls per hour and 24,000 tokens per day. Check the actual values under **AI monitor → Settings**, especially after an upgrade. Hosted requests require a standing grant. A local model uses compute and battery even though its tokens incur no hosted API bill.

The status shows local-only records, model reviews, measured input and output, in-flight reservations, and the remaining daily allowance. A request with missing usage retains its full reservation, including after a crash. The ledger covers automatic native and workflow reviews sharing this database. Manual AI requests have their own confirmation and limits. Daily accounting starts on upgrade.

**Paused** suspends automatic AI, including model discovery. Native rules and storage continue while intake has capacity. Resume in the same settings screen. The service excludes observations collected during the pause from automatic review.

```sh
./omamori siem ai-status
./omamori siem inbox
```

The CLI and TUI use the same configured native store. Update an existing managed copy with
**Host SIEM → Set up native collection**, or `./omamori siem install --scope user` for a login
service. On a previously configured server, use the original service scope and account.
Schema v4 starts queuing newly ingested evidence. Prior cases and reports remain available.

## Evidence and coverage

- A local pass counts coarse behaviors across up to 32,768 eligible, retained ingestion positions. It selects up to 1,024 representative records across that span, including rare patterns, native signals and observations spaced over time. The adaptive pass groups equivalent records into a bounded, persisted behavior history. It sends up to six representatives for an initial baseline, prioritizes changes such as a new command or a linked security sequence, and rechecks up to four representatives from an active quiet stream every 30 minutes when budget is available. Unchanged windows can advance using zero model calls. The model sees only the selected records and their local frequency context. The sketch expires older entries so an earlier review cannot suppress a pattern indefinitely.

- Budget admission measures the guarded provider request and reserves input and maximum output before dispatch. The worker can shrink the evidence sample or output limit to fit the remaining allowance. It records reported usage even for rejected answers. When the next request cannot fit, the monitor displays the reset time. UTC midnight is 09:00 in Japan.
- Sensor and operator-queued investigation reviews draw from the same automatic budget. Covered workflows send bounded, source-specific evidence. Searching, hashing, import parsing, patch comparisons and containment execution run deterministically.

- High-rate hosts can produce more events than a model can inspect individually. Omamori retains up to 32,768 native event positions for pending review and prioritizes recent evidence when behind. The monitor distinguishes individual reviews, local count coverage and omitted observations. Full retained telemetry remains available in Hunt.
- A suspected finding must cite actual fields in the supplied window. Code validates identifiers, facts and claimed relationships, sets the alert level, and links the original event IDs. Unsupported suspicions can be suppressed. Invalid answers never become findings. A checked citation establishes the observation; an analyst still verifies its security significance.
- The collector commits its events, native alerts and AI queue positions together. A successful review commits its findings and cursor together. Model-call budget is reserved before dispatch and survives a restart. Failures leave the window pending, with bounded retries and visible state. A settings change or pause cancels an in-flight review. A request that already reached its configured provider cannot be recalled.
- A native rule match can generate a notice even when the AI is unavailable. Repeated related notices are grouped, and recent notices can be delivered together. The durable inbox retains distinct findings. A submitted desktop notification still depends on OS permissions and the login session. A headless server can use a separately authorized HTTPS webhook. Notification payloads contain generic information; full event content stays in the inbox.

Background review defaults to a local model at `127.0.0.1:11434`. Cloud review is enabled only
after the operator authorizes the destination, bounded fields and budget. Only observations
ingested after that cloud grant is applied by the service are eligible. A new grant fences the ingestion sequence as well as the timestamp. Resuming after a pause also excludes evidence collected during the pause. For model selection, service credentials and
notification delivery, see [AI watch settings](ai-watch-settings.md).

## Offline efficiency check

A replay of 2,560 synthetic macOS observations over 40 one-minute windows included one changed command. Reviewing every window would have prepared 40 requests containing 421,228 serialized bytes. Adaptive review prepared three requests containing 9,008 bytes in total. It reviewed the baseline, the changed command at minute 12 and the quiet-stream audit at minute 30. This comparison measures guarded request bytes. Provider framing, generated output, billed tokens and battery consumption are outside the measurement.

```sh
go test -run '^TestAdaptiveOfflineReplay$' -v ./internal/hostmonitor
```

## What the local-model check established

On November 19, 2026, the production Ollama chat adapter reviewed three synthetic Linux event windows using the installed `qwen3.8-unc:latest` model, a 16K context, zero temperature and a 1,024-token output allowance. Each window produced zero built-in rule alerts. The model chose candidate observations. The checker linked their actual values and attached corroborating host fields where appropriate.

| Synthetic window | Checked AI findings | Other outcome |
| --- | --- | --- |
| Successful login and routine host maintenance | 0 | Model returned a valid quiet verdict |
| Web-service account performing a privileged synthetic payroll export followed by a transfer | 1 medium data-access hypothesis | A chronological connection between two native events, supported by eight checked fields |
| Four password failures followed by a successful public-key login for the same account and address | 0 | Model abstained; it missed the sensitivity target in this below-threshold example |

The same virtual payroll and benign inputs were evaluated separately with a temporary `qwen2.5:1.5b-instruct` model. Its nominations were suppressed in both windows, including the suspicious window. These measurements cover a few authored cases. Production detection and false-positive rates require a representative labeled evaluation.

To repeat the opt-in synthetic test using a model you already have locally:

```sh
OMAMORI_TEST_LOCAL_AI=1 \
OMAMORI_TEST_AI_ENDPOINT=http://127.0.0.1:11434 \
OMAMORI_TEST_AI_MODEL='your-installed-tag' \
go test -count=1 -v ./internal/aiwatch -run '^TestLocalModelSyntheticTriage$'
```

The test checks benign silence and expects a hypothesis on both suspicious examples. A missed expectation exits with a failing test and reports the window. It does not query your host evidence, send notifications, download any model, or contact an external provider.
