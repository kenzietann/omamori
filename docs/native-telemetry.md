# Native host telemetry

Omamori discovers the local operating system and reads its existing system log through a background collector. Native collection requires no Suricata, Wazuh, manual export, or AI provider. The selected log source and its access status are shown during setup. Source records carry their native timestamps. The store commits their identities, sanitized fields and the collection checkpoint together.

| Platform | Source in Hunt | What the collector reads |
|---|---|---|
| Linux with systemd | `journal` | The system journal available to the service account through the operating system’s `journalctl`. Fields include the OS-reported host, process, PID, unit, UID and message when present. The same SSH, sudo, account and cron recognizers used for log imports normalize native messages. |
| macOS | `macos` | Retained default and info records from SSH, sudo, su, login, loginwindow, authd, opendirectoryd, securityd, syspolicyd and tccd, selected kernel shutdown/panic messages, and reported loss markers. Omamori invokes Apple’s system log reader directly. Privacy redaction and the availability of retained records depend on macOS. |

## Reading a status

**Ready** means the native reader responded under the probing account. A Linux journal probe checks for a readable system record. The macOS probe checks that a filtered query succeeds. An empty interval can be normal. **Limited** indicates restricted access or a system journal without confirmed visible entries. **Unavailable** indicates an unsupported platform, an absent reader or a failed probe. On Linux, review the service account’s access to the system journal (commonly the `systemd-journal` group). Host programs and services contribute records only when they actually log an event.

## Resuming safely

- The first read starts one minute in the past. Stored records use stable SHA-256 identities; identical SSH messages at different journal positions remain separate events. Clearing the checkpoint or switching stores changes where collection begins.
- Linux verifies the stored native cursor against the retained entry before proceeding. After a vacuum or replacement removes it, Omamori reports a possible gap, rereads from the last event’s whole second and relies on record identities for overlap. [Journal cursor semantics](https://www.freedesktop.org/software/systemd/man/latest/sd_journal_get_cursor.html)
- macOS reads time windows ending ten seconds behind the clock so logd can persist its live buffers. Inside a busy second, pages are ordered by source time and evidence ID, so a reordering of equal timestamps between reads keeps records distinct. Identical observable entries retain occurrence numbers. Changing the service account’s visibility can change how macOS renders a record. A missing resume anchor, a loss marker, a backward clock jump, a backlog older than 24 hours or more than 32,768 selected entries in a single second raises the possible-gap indicator. The collector catches up within retained history. An entry that macOS never retains, or that arrives after its completed window, can be absent.
- Each call returns up to 256 normalized events. Malformed, unavailable or oversized records count as skipped; local log fields and raw command diagnostics are excluded from collector status errors. The baseline covers host log telemetry. It does not capture packets or create an OS execution audit trail where the host itself emits no records.

## Verification

The Linux CI smoke installs the collector from the release archive as a system service (`--system-service`) against a temporary SQLite store, emits a marked system-journal record, and verifies its native timestamp, source reference and sanitized message through Omamori. It then uninstalls the service and removes its store. Without the flag, the script runs the collector in the foreground instead. [CI smoke](../scripts/test-native-journal.sh)

The November 18, 2026 acceptance run used a disposable Debian 13 arm64 guest with systemd 257 and OpenSSH. Installing at system scope collected a normal login while the TUI was closed. After reboot, the enabled service collected another login with its account, source address and timestamp. The normal TUI found it without a supplied file or sensor export. A separately created fixture account produced a linked account-creation alert. The source probe also showed limited access for an account without journal permissions. macOS verification read 1,024 distinct native records in a bounded, read-only check.
