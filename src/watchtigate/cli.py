"""Collect filesystem events and query the local investigation timeline."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import difflib
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import sys
from threading import Event

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an ISO 8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise argparse.ArgumentTypeError("include a timezone, such as +07:00 or Z")
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY,
            observed_at TEXT NOT NULL,
            kind TEXT NOT NULL,
            is_directory INTEGER NOT NULL,
            path TEXT NOT NULL,
            destination TEXT,
            matched_patterns TEXT NOT NULL,
            sha256 TEXT,
            snapshot TEXT
        );
        CREATE INDEX IF NOT EXISTS events_time ON events(observed_at, id);
    """)


def read_version(path, snapshot_limit):
    """Read a regular file and reject versions that changed during the read."""
    fd = None
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or path.resolve() != path:
            return None, None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as stream:
            fd = None
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
                return None, None
            digest = hashlib.sha256()
            content = bytearray() if snapshot_limit and opened.st_size <= snapshot_limit else None
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
                if content is not None:
                    if len(content) + len(chunk) <= snapshot_limit:
                        content.extend(chunk)
                    else:
                        content = None
            after = os.fstat(stream.fileno())
            current = path.lstat()
            if (
                not os.path.samestat(opened, current)
                or (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
                != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            ):
                return None, None
        snapshot = None
        if content is not None and b"\x00" not in content:
            try:
                snapshot = content.decode("utf-8")
            except UnicodeDecodeError:
                pass
        return digest.hexdigest(), snapshot
    except (OSError, RuntimeError):
        return None, None
    finally:
        if fd is not None:
            os.close(fd)


class Recorder(FileSystemEventHandler):
    def __init__(self, database, patterns, snapshot_limit, stopped):
        self.database = database
        self.patterns = patterns
        self.snapshot_limit = snapshot_limit
        self.stopped = stopped
        self.error = None

    def on_any_event(self, event):
        if self.error or event.event_type not in {"created", "modified", "moved", "deleted"}:
            return

        observed_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        source = Path(os.fsdecode(event.src_path))
        destination = Path(os.fsdecode(event.dest_path)) if event.dest_path else None
        names = [source.name.casefold()]
        if destination:
            names.append(destination.name.casefold())
        matches = [
            pattern for pattern in self.patterns
            if any(fnmatch.fnmatchcase(name, pattern.casefold()) for name in names)
        ]
        digest, snapshot = None, None
        if not event.is_directory and event.event_type != "deleted":
            digest, snapshot = read_version(destination or source, self.snapshot_limit)
        try:
            with closing(connect(self.database)) as db, db:
                db.execute(
                    """INSERT INTO events (
                        observed_at, kind, is_directory, path, destination,
                        matched_patterns, sha256, snapshot
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (observed_at, event.event_type, event.is_directory, str(source),
                     str(destination) if destination else None, json.dumps(matches), digest, snapshot),
                )
        except sqlite3.Error as exc:
            self.error = exc
            self.stopped.set()


def watch(args):
    candidates = {Path(directory).resolve(strict=True) for directory in args.directories}
    if any(not directory.is_dir() for directory in candidates):
        raise ValueError("all watch paths must be directories")
    directories = sorted(
        directory for directory in candidates
        if candidates.isdisjoint(directory.parents)
    )
    if any(args.db.is_relative_to(directory) for directory in directories):
        raise ValueError("the database must be outside the watched directories")
    args.db.parent.mkdir(parents=True, exist_ok=True)
    with closing(connect(args.db)) as db:
        initialize(db)

    stopped = Event()
    patterns = args.pattern if args.pattern is not None else ["*hacked*", "*bejak*"]
    recorder = Recorder(args.db, patterns, args.snapshot_bytes, stopped)
    observer = Observer()
    for directory in directories:
        observer.schedule(recorder, str(directory), recursive=True)
    previous = signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    try:
        observer.start()
        try:
            print(f"Watching {len(directories)} directories. Press Ctrl+C to stop.", flush=True)
            while not stopped.wait(timeout=0.5):
                if not observer.is_alive() or any(not emitter.is_alive() for emitter in observer.emitters):
                    raise RuntimeError("a filesystem observer stopped unexpectedly")
        finally:
            observer.stop()
            observer.join()
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, previous)
    if recorder.error:
        raise recorder.error


def timeline(args, db):
    if args.since and args.until and args.since > args.until:
        raise ValueError("--since must be earlier than or equal to --until")
    conditions, parameters = [], []
    if args.since:
        conditions.append("observed_at >= ?")
        parameters.append(args.since)
    if args.until:
        conditions.append("observed_at <= ?")
        parameters.append(args.until)
    if args.path is not None:
        conditions.append("(instr(path, ?) > 0 OR instr(destination, ?) > 0)")
        parameters.extend([args.path, args.path])
    if args.flagged:
        conditions.append("matched_patterns != '[]'")
    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    rows = db.execute(
        f"""SELECT id, observed_at, kind, is_directory, path, destination,
                   matched_patterns, sha256
            FROM events {where} ORDER BY observed_at DESC, id DESC LIMIT ?""",
        [*parameters, args.limit],
    )
    for row in rows:
        event = dict(row)
        event["matched_patterns"] = json.loads(event["matched_patterns"])
        event["is_directory"] = bool(event["is_directory"])
        print(json.dumps(event))


def show_diff(args, db):
    versions = []
    for event_id in (args.before, args.after):
        event = db.execute(
            "SELECT path, destination, snapshot FROM events WHERE id = ?", (event_id,),
        ).fetchone()
        if event is None or event["snapshot"] is None:
            raise ValueError(f"event {event_id} has no saved text snapshot")
        versions.append(event)
    before, after = versions
    lines = difflib.unified_diff(
        before["snapshot"].splitlines(keepends=True),
        after["snapshot"].splitlines(keepends=True),
        fromfile=f'{before["destination"] or before["path"]} (event {args.before})',
        tofile=f'{after["destination"] or after["path"]} (event {args.after})',
    )
    for line in lines:
        if line.endswith("\n"):
            print(line, end="")
        else:
            print(line)
            print("\\ No newline at end of file")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path.home() / ".watchtigate/events.sqlite3")
    commands = parser.add_subparsers(dest="command", required=True)
    monitor = commands.add_parser("watch", help="record events from one or more directories")
    monitor.add_argument("directories", nargs="+")
    monitor.add_argument("--pattern", action="append", help="case-insensitive basename glob; repeatable")
    monitor.add_argument("--snapshot-bytes", type=int, default=0, help="save UTF-8 files up to this size")
    query = commands.add_parser("timeline", help="query the database as JSON Lines")
    query.add_argument("--since", type=timestamp)
    query.add_argument("--until", type=timestamp)
    query.add_argument("--path", help="case-sensitive literal substring of either event path")
    query.add_argument("--flagged", action="store_true")
    query.add_argument("--limit", type=int, default=100)
    diff = commands.add_parser("diff", help="compare snapshots by event ID")
    diff.add_argument("before", type=int)
    diff.add_argument("after", type=int)
    args = parser.parse_args()
    try:
        args.db = args.db.expanduser().resolve()
        if args.command == "watch":
            if args.snapshot_bytes < 0:
                raise ValueError("--snapshot-bytes must be non-negative")
            watch(args)
        else:
            if not args.db.is_file():
                raise ValueError(f"database not found: {args.db}; start watch first")
            with closing(connect(args.db)) as db:
                if args.command == "timeline":
                    if args.limit < 1:
                        raise ValueError("--limit must be positive")
                    timeline(args, db)
                else:
                    show_diff(args, db)
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        print(f"watchtigate: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
