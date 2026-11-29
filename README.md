# Watchtigate

Watchtigate is a Python CLI for monitoring changes across multiple directories and investigating them through a local timeline. It records filesystem events in SQLite, flags configurable filename patterns, and optionally saves small text versions for diffs.

## Install

Requires Python 3.10 or newer. Run from a checkout of this repository.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install .
watchtigate --help
```

In Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1` or run the CLI directly as `.\.venv\Scripts\watchtigate.exe`.

## Monitor directories

```sh
watchtigate watch ./site ./configs
```

Directories must already exist. Watching is recursive. Press Ctrl+C to stop. By default, the agent flags basenames containing `hacked` or `bejak`, ignoring case. Supply repeatable shell-quoted globs to replace the defaults.

```sh
watchtigate watch ./site ./configs --pattern '*hacked*' --pattern '*bejak*' --pattern '*.pdf.exe' --snapshot-bytes 65536
```

The database defaults to `~/.watchtigate/events.sqlite3`. To choose another database, put `--db PATH` before the subcommand on **every** invocation. Keep the database outside watched roots.

## Investigate an incident

Run queries in a second terminal or after stopping the watcher.

```sh
watchtigate timeline --since '2026-11-30T01:00:00+07:00' --until '2026-11-30T03:00:00+07:00'
watchtigate timeline --path /site/ --flagged --limit 25
watchtigate diff 12 19
```

Time bounds are inclusive and require a timezone. Timeline output is JSON Lines, newest first, with event IDs, UTC observation time, source and optional destination, matched patterns, and SHA-256 when available. The diff command compares the two saved text snapshots selected by their event IDs.

## Scope and data handling

- The timeline starts when the watcher runs. It does not backfill changes or establish an initial baseline. Observation times reflect when Watchtigate processed an event.
- Files deleted or rewritten before the watcher can read them may have no captured hash or snapshot. OS event delivery may coalesce events, and one operation may generate several events, including parent directory changes.
- Filename matches are leads for manual review. Both names are evaluated on a move.
- Moves across separately watched roots may appear as a deletion and a creation, depending on the OS watcher.
- Text snapshots are disabled by default and may contain sensitive data when enabled. Restrict access to the database. Storage grows as events accumulate, and a per-file snapshot limit does not cap total storage.

## Contributing

Describe the expected behavior and include a reproducible example when reporting a bug. For pull requests, include the commands used to verify your changes.

The original `script.py` remains available for its original logging workflow.

## License

MIT. See [LICENSE](LICENSE).
