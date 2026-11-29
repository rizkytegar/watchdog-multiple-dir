# Watchtigate

Watchtigate is a Python CLI for monitoring multiple directories and investigating file and folder changes over time. It records events in SQLite, flags names that match configurable patterns, and can save text snapshots for line-by-line diffs.

## Install

Requires Python 3.10 or newer. Run these commands from the repository root.

**Linux and macOS**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
watchtigate --help
```

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
watchtigate --help
```

## Quick start

Start a recursive watch on two existing directories. Replace `./site` and `./configs` with the paths you want to monitor.

```sh
watchtigate watch ./site ./configs
```

Watchtigate records file and folder creation, modification, moves, and deletion. It flags names containing `hacked` or `bejak` regardless of case. Press **Ctrl+C** to stop.

Open a second terminal with the same virtual environment active and query the timeline.

```sh
watchtigate timeline --limit 20
watchtigate timeline --flagged --path settings
watchtigate timeline --since '2026-11-30T01:00:00+07:00' --until '2026-11-30T03:00:00+07:00'
```

The timeline returns JSON Lines, newest first. Each row includes an event ID, observation time in UTC, event type, path, and any matching patterns. Move events include the destination. A SHA-256 hash is included when Watchtigate can read the file. Time filters are inclusive and require a timezone. The path filter matches a literal substring in either event path.

## Customize monitoring

Pass `--pattern` once per glob to replace the default name patterns. Quote each glob so the shell passes it to Watchtigate. Patterns apply to file and folder basenames, including both names on a move.

```sh
watchtigate watch ./site ./configs --pattern '*hacked*' --pattern '*bejak*' --pattern '*.pdf.exe'
```

Enable snapshots to keep UTF-8 file versions up to a chosen size. The following example sets a 64 KiB limit per version.

```sh
watchtigate watch ./site ./configs --snapshot-bytes 65536
watchtigate diff 12 19
```

Run `diff` in a second terminal or after stopping the watcher. Replace `12` and `19` with timeline event IDs for two events with saved snapshots, in before-and-after order.

## Storage and event coverage

- The database defaults to `~/.watchtigate/events.sqlite3`. Keep it outside watched directories. To use a different location, put `--db PATH` before the subcommand on each invocation.
- The timeline covers events observed while the watcher is running. Observation times reflect when Watchtigate processed each event. One filesystem operation can generate multiple events, and moves between separately watched roots can appear as a deletion and a creation.
- Hashes and snapshots depend on the file still being readable when Watchtigate processes the event. Treat a filename match as a lead for review.
- Snapshots are disabled by default. If enabled, restrict access to the database because it may contain sensitive text. The per-version size limit allows the database to grow as events accumulate.

## Contributing

For bug reports, include the operating system, Python version, the command you ran, and steps to reproduce the behavior. For pull requests, include how you verified the change.

## License

[MIT](LICENSE).
