# Native SIEM service

Open **Omamori UI** to configure collection on this computer, or use the lifecycle commands below. The service runs its own copy of the Omamori executable. The TUI can close while the operating system continues collecting.

| Scope | Linux | macOS | Account |
|---|---|---|---|
| `user` | systemd user unit, normally starts at login | LaunchAgent in the user's graphical login domain | Current user |
| `system` | systemd system unit enabled at boot | LaunchDaemon loaded at boot | The original account when using sudo, or root when installed directly by root |

```sh
omamori siem install --scope user
omamori siem status --scope user
omamori ui
```

For an always-on server use system scope. For example, installing from an administrator's normal account with `sudo omamori siem install --scope system` gives the service a boot-time supervisor. The collector runs as that account and shares its default store with the unprivileged TUI. A Linux system service uses the `systemd-journal` supplementary group where available. User scope has the journal permissions of the user; macOS source access follows the host's permissions. A Linux systemd user manager can also survive logout when its administrator enables lingering.

Choose one service scope per database. To switch scopes, stop the previous service before installing the new one.

The default database is `~/omamori-data/omamori.db` for the collector account. To use a different SQLite database, add `--db /absolute/path/cases.sqlite` during setup and use that same file in the TUI. Database directories must be writable by the collector account. A system-scope service using an encrypted or network home can only access it once that home is available. A root installation started directly by root uses root's home and store.

Use `omamori siem status --scope user` or `--scope system` to see the registered account, database, manager state, automatic startup and unit path. **Stop** disables automatic startup; **Start** enables it. `omamori siem uninstall --scope user` removes the managed service definition and executable and preserves the evidence database. System changes need administrator access, including removal. Re-run `siem install` from the new executable after upgrading to publish and restart the managed collector. The same command repairs an interrupted installation. A service whose supervisor is running may still have limited source coverage; check ingestion status in the TUI.

For a release that includes native collection, `install.sh` defaults to automatic SIEM setup. A non-root installation registers a login service for the installing account. A root installation registers a boot service. An interactive terminal displays the recommended scope, accepts Enter for that choice and offers a binary-only option. Automatic service setup stays within the current privilege level. In a noninteractive session, an unavailable service manager leaves a usable binary and prints the command to finish setup.

Set `OMAMORI_SIEM_SCOPE=skip` for a binary-only install. Set `user` or `system` to require that specific setup and get a failing exit status if it cannot be registered. Explicit unattended system setup requires an administrator context or configured sudo access. Older pinned release binaries keep their original behavior. Homebrew prints the first-run TUI command. Running `omamori siem status` finds the installing account's registered scope and store; `--scope` selects one explicitly.

The service manager locations are `~/.config/systemd/user/omamori-siem.service` (or the XDG configuration directory) and `/etc/systemd/system/omamori-siem.service` on Linux. On macOS the plist is `io.github.kenzietann.omamori.siem.plist` under `~/Library/LaunchAgents` or `/Library/LaunchDaemons`. [systemd service lifecycle](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) · [Apple launchd jobs](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)

## Manage local evidence capacity

The collector pauses intake when the used SQLite pages plus WAL reach 4 GiB, or when the database filesystem has less than 256 MiB available. It keeps its checkpoint while paused. The store can also contain imports and cases from other workflows.

Open **Host SIEM → Prune old host evidence**. Enter an age such as `30d` or `48h` and run **Preview** to see eligible and protected counts. To delete eligible records, select **Apply**, review the absolute cutoff and database, then press **Ctrl+Y**. In a terminal:

```sh
omamori siem prune --older-than 30d
omamori siem prune --older-than 30d --apply
```

Pruning targets the current machine’s native source in the selected SQLite database. Cases keep their explicitly linked alerts. Every retained alert keeps all its linked events, including older evidence. An alert must have both its trigger and end strictly before the cutoff to qualify. Events exactly at the cutoff stay searchable. Imported runs and other hosts are outside the operation.

Apply commits short transactions. Interruption leaves completed pages pruned, and the same command can resume. Lifetime collection counters and the source checkpoint remain available. Counts on the stored run show the currently retained evidence. A collector whose detection history changed during a prune rereads its checkpoint before committing more evidence.

SQLite can reuse the database pages that pruning releases. The database file may retain its original length. Apply also attempts to truncate the WAL; an existing reader can delay this, which the report identifies. Physical low-disk conditions can still require freeing filesystem space. Pruning is a one-time operation. A later source replay after a gap can import previously removed evidence again. A short retention age can remove the history a later multi-event rule would need. There is no scheduled deletion.
