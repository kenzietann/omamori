# Continuous AI review settings

Open **Host SIEM → AI monitor** and choose its settings. The collector owns the worker, so the terminal can close. The monitor inbox retains checked findings and rule alerts independently of desktop delivery.

## Local startup

New stores use an installed local Ollama model with automatic selection. The default review scope covers native host events and eligible sensor alerts. The collector uses local rules and groups recurring observations before selecting examples for the model. Generic desktop notices start at medium severity.

| Default for a new configuration | Combined tokens per UTC day | Requests per rolling hour | Output tokens per request |
| --- | ---: | ---: | ---: |
| Local Ollama | 120,000 | 12 | 384 |
| Newly selected cloud provider | 24,000 | 4 | 384 |

The cloud form starts with native host events when switching from local inference. You can set a smaller allowance, choose the review sources and change providers in **Configure continuous analysis**. Explicit limits from older saved settings carry over. An older saved policy starts with native host events only, including when its owner had previously approved a cloud destination.

**Pause AI monitoring** stops background model reviews. Native collection, deterministic detections and the inbox continue. You can change limits while paused and select **Resume AI monitoring** when ready. The collector excludes evidence received during the pause from future automatic review, including when the service was closed between pause and resume. If Ollama is unavailable, the monitor reports that state and retries later.

## What counts against the allowance

Automatic review of native events, eligible sensor alerts and explicitly queued investigations draws from one daily allowance in the collector database. Manually launched analyst or rule-writing sessions have separate limits. Changing model, scope or credentials and restarting the collector preserves the day’s ledger.

Before a request, Omamori reserves headroom for both the serialized input and the maximum reply. It uses the bounded model context for local inference and a conservative byte-based estimate for cloud inference. Each complete pair of provider counters replaces the reservation with the reported input and output, including available counts from rejected answers. If a request ends without usable counters, its allowance stays held for the dispatch day. **AI monitor** shows measured input and output, in-flight reservations, held allowance and the remaining balance. The daily allowance renews at 00:00 UTC. Cloud providers control their own tokenization and billing, so their usage reports are the source for invoice totals.

Auto selection inspects installed models on the local Ollama server at `http://127.0.0.1:11434`. It prefers smaller weight classes and instruction/chat models within a class. Each selection must advertise local model metadata and completion capability. Embedding and cloud-backed models are excluded, including local aliases that advertise a remote host or model. You can enter a specific installed model name. Model installation is an operator action.

The watcher rechecks the model metadata immediately before inference. It uses Ollama’s native chat API with a schema restricted to visible evidence references, a context sized from 2,048 to 16,384 tokens to fit the request, the configured output cap, zero temperature, and thinking and streaming disabled. The HTTP client connects directly to loopback and rejects redirects. The local Ollama service is part of the trust boundary. Operators can enforce local-only mode on the Ollama server itself with `OLLAMA_NO_CLOUD=1`. [Ollama model metadata](https://docs.ollama.com/api-reference/show-model-details) · [Ollama local-only configuration](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features)

## Authorize a cloud provider

1. Select **Set a service API key**, choose the cloud provider, and enter the credential in the masked field. Review the storage and destination and press **Ctrl+Y** to save it.
2. Select **Configure continuous analysis**, choose the provider, enter an explicit model ID, select the authorized sources and set the daily token allowance, hourly request limit and maximum reply size.
3. The recurring authorization preview shows the endpoint, model, store, and evidence scope. Press **Ctrl+Y** to authorize the collector. Bounded, sanitized windows can include account names, IP addresses, process names, command strings and log messages. Sensor and investigation summaries can also include the selected source’s findings when enabled. Eligible evidence starts at the time the confirmed settings are written. A newly authorized cloud provider does not inherit older queued evidence.
4. **Pause AI monitoring** revokes recurring model access. Resume with cloud review requires a new confirmation. Changing the destination, model or limits requires confirmation. Replacing or forgetting the service key invalidates a previously resolved provider; a rotated key requires a new grant.

Operator settings are private to the service account and SQLite destination. They live in the owner-only directory `<database>.ai-watch/`. Settings are separate from the foreground AI provider choices. Service keys and webhook URLs have dedicated `0600` files, outside SQLite. These files are readable by the owning account and administrators and are **not encrypted**. Neither the worker’s API keys nor its webhook URLs are written to the database, included in the consent preview, or printed. Moving a cloud policy to another database path invalidates its recurring authorization.

## Desktop and headless notifications

Desktop notices contain a fixed prompt to open the inbox. macOS uses its notification interface through a static `osascript` command. Linux uses the local user’s freedesktop notification bus through `notify-send` or `gdbus`, when available. A boot service can find its own user’s local bus after login. The recorded **submitted** state means the OS accepted the command. Desktop permissions and Focus/Do Not Disturb settings control display. A headless host can keep evidence in its inbox or use a webhook.

Choose **Set an HTTPS notification hook**, enter the receiver URL in the masked field, and review the destination host before pressing **Ctrl+Y**. The service makes one bounded HTTPS POST for a qualifying batch and rejects redirects. The JSON carries four fields:

```json
{"product":"Omamori","event":"security_notice","count":2,"severity":"high"}
```

The destination path and query may contain a token, so only the hostname and explicit port appear in the TUI. A successful HTTP response records **submitted**. An HTTP rejection records **failed**. A connection failure or timeout records **unconfirmed**, since the receiver may already have accepted it. **Forget notification hook** removes this subscription independently of the model grant. The inbox remains the source for complete findings and evidence.
