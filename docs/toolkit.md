# Where Omamori stands against the blue-team toolkit

Open `omamori ui` and press `/` to find an action by task, tool or evidence type.
Omamori's own collector covers one Linux or macOS host and uses operating-system logs directly.
Its rules, alert inbox, hunts and cases can run locally. AI review uses an installed local model
or a provider you authorize. Enterprise SOC deployment also needs centralized enrollment,
cross-host correlation and shared analyst access.

| Analyst workflow | What you can do in the TUI | Remaining work |
|---|---|---|
| Native host SIEM | Detect the OS, collect native events, apply rules and continuously review evidence with AI. Receive suspected activity in the inbox, on the desktop or through an authorized webhook, then investigate the original records. | Remote fleet enrollment, Windows native collection and centralized cross-host correlators |
| Threat hunting and triage | Save named hypotheses and filters, rerun rolling or absolute time windows, follow event and alert IDs into cases. | Scheduled hunts and per-alert analyst dispositions |
| Network discovery and monitoring | Read Nmap XML inventories, analyze packet captures and follow Suricata EVE from a checkpoint. | Scheduled inventory, live packet capture and external exposure search |
| Endpoint monitoring and correlation | Follow Wazuh alerts, normalize supported Windows exports and run behavioral and temporal rules across stored source files. | Native EVTX, osquery ingestion and remote collection |
| Detection engineering and intelligence | Import MISP and STIX snapshots, apply source validity and a local expiry, match indicators, review CISA KEV and export rule mappings to ATT&CK Navigator. | TAXII synchronization, MISP sharing and broader STIX pattern support |
| Vulnerability and patch management | Assign Trivy findings to an asset, owner and due date. Compare later inventories with tracked baselines and inspect evidence by state. | Patch deployment and package-manager-specific version ordering |
| Malware and memory analysis | Review ClamAV, Volatility, Cuckoo and CAPE exports. Pivot from a sample hash to signatures, process and network observations, file rules and cases. | Sample execution, native YARA and raw memory/disk image acquisition |
| Incident response and containment | Preserve hashes and case timelines, isolate or release one onboarded Defender device, record receipts and reconcile uncertain outcomes. | Identity response actions and additional EDR vendors |
| Response workflows | Review alerts, link them to cases and record operator-approved actions. | General SOAR playbooks, a connector catalog and multi-analyst approvals |
| Detection validation | Run synthetic evidence through the rules and replay checked analyst responses. | Continuous breach-and-attack simulation and coverage across a fleet |

**Review tool exports** accepts Nmap XML, Trivy vulnerability JSON, ClamAV scan logs, flat
Volatility 3 `windows.pslist` JSON, MISP events, STIX 2.1 bundles and CAPE/Cuckoo reports. Choose a file inside the evidence folder. The report identifies
the file by SHA-256 and gives the source location of each row. Results are paged in groups of 25.
Enabling storage saves every retained observation and links scanner findings to their underlying
events. Browsing another page or repeating the same import reuses its run. Changing the source or
its catalog enrichment produces a new revision. Stored timeline entries use the first review time for that revision. Source-provided timestamps, when available,
remain in the observation fields. See the upstream formats for [Nmap](https://nmap.org/book/output-formats-xml-output.html),
[Trivy](https://trivy.dev/docs/latest/configuration/reporting/), [ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html)
and [Volatility](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.windows.pslist.html).

**CISA KEV catalog** downloads the public catalog after confirmation and validates it before replacing
the saved file. The TUI shows bytes received and a percentage when the server supplies a total.
Trivy reviews use that local copy and show listed CVEs first. A KEV match describes exploitation of
the vulnerability in the wild. An analyst still needs asset evidence to establish local compromise.
[CISA’s catalog and data mirror](https://github.com/cisagov/kev-data)

**ATT&CK rule coverage** lists the techniques and subtechniques declared by your loaded event and
file rules, the rules behind each mapping and the number of unmapped rules. Filter by ID or rule
name. The optional local Navigator layer uses rule counts as scores. Validate detection
effectiveness separately against representative telemetry. [Navigator layer format](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)

See the [investigation walkthrough](investigation-workflows.md), [sensor watch guide](sensor-watch.md) and [Defender setup guide](defender.md) for operator controls and verification limits.

## 1. Network and traffic analysis

| Stands in for | What exists | What is missing |
|---|---|---|
| Zeek | Reads Zeek JSON logs (conn, http, dns, notice). Rules for a sweep of internal addresses, a port scan and a large upload | Zeek TSV logs. Most of its protocol analysis |
| Suricata / Snort | Reads Suricata EVE JSON (alert, http, dns, flow, tls). A rule for alerts of severity 1 | Its own packet inspection and signatures |
| Wireshark / tshark, Arkime | Reads pcap and pcapng into Zeek-like connection, HTTP and DNS events (with the TLS server name), found by its bytes in any folder; the same rules read them ([pcap.md](pcap.md)) | Live capture, TCP reassembly, more protocols, a packet view, storing captures |

Checking the tools themselves: `omamori lab` attacks a Debian server that it builds in Docker, on a network
with no way out, and scores what Omamori finds in its logs, files and traffic ([lab.md](lab.md)). It stands
in for detection-validation tools such as Atomic Red Team or Caldera, for one fixed attack and only against
its own server.

## 2. Endpoint and host monitoring

| Stands in for | What exists | What is missing |
|---|---|---|
| Sysmon | Reads Sysmon and Windows Security events from Winlogbeat/NXLog JSON (process, network, logon) | Native EVTX. Rules for these events |
| Velociraptor | `forensics`: read-only collection of Linux and macOS artifacts with a hash manifest, rules and a timeline | Remote collection, a query language and native Windows artifact collection |
| osquery | Process and socket snapshots come from saved system command output | Import osquery snapshots and differential results with their query names and host identifiers |

## 3. Threat intelligence and detection engineering

| Stands in for | What exists | What is missing |
|---|---|---|
| Sigma | A documented subset as the rule format, with correlations, aliases and tests inside the rule | Conversion to other SIEM query languages. Many modifiers |
| MISP | `--indicators`: YAML lists, MISP events and STIX bundles can mark events by address, domain and SHA-256 ([demo.md](demo.md)) | Automatic feed synchronization, sharing, sightings and scoring |
| YARA | File rules in `forensics`: text, hex and RE2 strings with a condition and tests in the rule, over `/tmp`, `/dev/shm`, homes, web folders and more; hits are alerts with the SHA-256 from the manifest ([file-rules.md](file-rules.md)) | Modules (`pe`, `elf`), string counts and offsets in the condition, loading YARA rules, a scan outside forensics, AI drafting of file rules |
| AI rule writing | `rule draft`: the AI writes the matching part of one rule for events you point at; code accepts it only if it loads, passes its tests, matches every example, matches nothing on built-in benign days or `--benign` logs, and is not too broad ([rule-writing.md](rule-writing.md)) | Correlation rules, a live model measurement, the dashboard |

## 4. SIEM, log management and orchestration

| Stands in for | What exists | What is missing |
|---|---|---|
| Elastic / OpenSearch | Store on SQLite, PostgreSQL or MariaDB with exact and substring search, the local dashboard | Full-text index, fleet ingestion and scheduled hunts |
| Application logs (Loki, Datadog Logs) | Reads the logs of the most used backend frameworks, Docker and the systemd journal, with rules for attacks on login APIs and applications, measured on sixteen real setups ([apps.md](apps.md)). Runs native journal or selected macOS log collection with local retention | Distributed application log collection and long-term centralized storage |
| Wazuh | Reads Wazuh alert JSON. Syslog and web log rules | File integrity monitoring and native endpoint agents |
| TheHive | Cases with linked alerts, versions and timelines | Tasks, assignment, several users, observables |

## What is AI-powered today

`rule draft` (also in the home screen): the AI drafts the matching part of a detection rule and code decides whether it is
accepted ([rule-writing.md](rule-writing.md)).

`analyze` and `forensics --analyze` use AI to relate selected evidence and suggest review steps.
The background monitor uses bounded samples for native signals, sensor alerts and investigations
an operator queues. Both paths check model claims against recorded evidence. Collection, rule
matching, imports, hashing and containment execution run independently of inference.
[Continuous AI monitoring](continuous-ai.md)
