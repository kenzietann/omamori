# Sensor watch

Start `omamori ui <folder>` and choose **Sensor watch**. Select **Suricata EVE JSONL** or **Wazuh alerts JSONL**, give the file path relative to the folder, then confirm the database destination. The sensor name defaults to this computer’s hostname. Set a stable name when several collectors share a database.

The watcher reads complete records from the beginning of a new source. **Esc** returns to the menu while collection continues. Open **Hunt stored evidence** to search events or alerts by source (`suricata` or `wazuh`), field (`sensor`, `src_ip`, or `wazuh_rule_id`, for example), and time. Choose **Sensor watch** again to see counts and the last committed position. Press **s** to stop. Press **r** on the stopped screen to resume or choose another file. Quitting the TUI stops its watcher.

## What gets recorded

Each accepted line becomes a sanitized event. A native Suricata alert or Wazuh alert also becomes a searchable alert linked to that event. Each alert keeps its sensor rule ID, signature title when available, and recorded event time. Detection and correlation across the full evidence set are available through **Detect**.

| Source | Omamori severity |
| --- | --- |
| Suricata signature priority | 1 high, 2 medium, 3 low, other or missing informational |
| Wazuh rule level | 12–16 critical, 9–11 high, 5–8 medium, 1–4 low, 0 informational |

The original numeric severity remains in the event fields. The status shows cumulative events, alerts, skipped records, duplicate positions, rotations or truncations, and possible gaps for the source. Malformed records and records larger than 64 KiB count as skipped. A final partial line waits for its newline while the file remains current.

## Restart and rotation

The checkpoint belongs to the sensor name, resolved evidence folder, relative file path and format in the configured database. Reuse those settings after restarting Omamori. Each transaction saves the checkpoint, events, alert links, and deduplication markers together.

Distinct positions in the same file generation retain separate evidence, including identical JSON at two offsets. A retry at the same position recognizes the file identity, truncation generation, byte offset and record hash. A copied record in a different file is a separate observation.

On a rename the watcher drains its open file. At restart it looks for the previous inode among up to 4,096 entries in the same directory. It can follow consecutive, uncompressed numbered rotations such as `eve.json.2`, `eve.json.1`, then `eve.json`. A shorter file or a changed checkpoint anchor indicates truncation and starts a new generation at byte zero. Data overwritten before reading, compressed or deleted rotations, and intermediate files using an unknown naming scheme can leave gaps. A byte-for-byte identical rewrite through the checkpoint is indistinguishable from the previous file. Keep sensor-side retention appropriate for the time the TUI may be stopped.
