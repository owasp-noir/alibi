"""Keep every scan, so the next one can say what changed.

A single scan answers "where do the views disagree today". The question that
follows it is always "and did I do that" -- whether a shadow API is new, how
long a phantom contract has stood, whether the endpoint behind a finding is
newly written or merely newly undocumented. None of that can be recovered from
one report, so each scan is written down.

**Why SQLite rather than a JSON file.** The questions above are all of the form
"the earliest scan in which X" and "the latest scan in which X". Against a
directory of JSON reports every one of them is a full read of the history;
against three small tables they are indexed lookups, and the file stays a
single artifact a developer can delete.

**One row per scan, endpoint *and view*.** Storing an endpoint's views as a
list on the endpoint row would be smaller and would make "when did this first
appear in each view" a scan-and-parse rather than a query -- and that question
is most of the reason for keeping history at all. An endpoint that was in the
code for a year and reached the specification last week is a different story
from one that arrived in both at once, and only the per-view grain tells them
apart.

**A finding is identified by rule, method and path -- not by its severity.**
Severity moves on its own: an endpoint that gains a `pii` tag, or a codebase
where noir's auth taggers start firing, shifts findings up and down without
anything about the disagreement changing. Treating a shifted severity as one
finding resolved and another raised would report churn as progress.

**Scan order comes from the row id, never from the timestamp.** Two scans a
second apart, or a machine whose clock steps back, must still order the way
they were recorded. The timestamp is for reading; the id is for sorting.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .index import Index
    from .rules import Finding

# Alongside the caches other tools drop in the directory they were run from --
# `.pytest_cache`, `.ruff_cache`. A scan history belongs to one project rather
# than to the user, so it does not go in a home directory, and `.alibi/` is
# already ignored by this repository's .gitignore.
DEFAULT_PATH = Path(".alibi/snapshots.db")

# Bumped whenever the tables below change shape. A database is opened only at
# exactly this version: nothing is guessed at, in either direction. When the
# first change lands, this equality check becomes a walk from the stored
# version up to this one through an ordered list of upgrade steps, applied in
# a single transaction -- there are no steps yet, so there is no list yet.
SCHEMA_VERSION = 2

# The version marker is created and read before anything else is touched, so a
# database this alibi cannot read is not written to on the way to refusing it.
_META_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scan (
    id      INTEGER PRIMARY KEY,
    at      TEXT NOT NULL,
    sources TEXT NOT NULL,
    -- Whether this scan recorded which rules evaluated. An empty ran_rule set
    -- is a real answer -- a scan where nothing had the views it needed -- and
    -- has to be told apart from a scan that never recorded the question.
    rules_recorded INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sighting (
    scan_id INTEGER NOT NULL REFERENCES scan(id),
    method  TEXT NOT NULL,
    path    TEXT NOT NULL,
    view    TEXT NOT NULL,
    PRIMARY KEY (scan_id, method, path, view)
);

-- Which rules actually ran. Without this, a scan that forgot to include the
-- contracts directory has no findings from SHADOW, and the next comparison
-- reads that as every shadow API having been fixed. The rules already refuse
-- to report a comparison that did not happen; history has to refuse it too.
CREATE TABLE IF NOT EXISTS ran_rule (
    scan_id INTEGER NOT NULL REFERENCES scan(id),
    rule_id TEXT NOT NULL,
    PRIMARY KEY (scan_id, rule_id)
);

CREATE TABLE IF NOT EXISTS finding (
    scan_id  INTEGER NOT NULL REFERENCES scan(id),
    rule_id  TEXT NOT NULL,
    method   TEXT NOT NULL,
    path     TEXT NOT NULL,
    severity TEXT NOT NULL,
    PRIMARY KEY (scan_id, rule_id, method, path)
);

CREATE INDEX IF NOT EXISTS sighting_endpoint ON sighting (method, path);
CREATE INDEX IF NOT EXISTS finding_identity  ON finding (rule_id, method, path);
"""


class SnapshotError(RuntimeError):
    pass


@dataclass(frozen=True)
class Timeline:
    """When one endpoint was first and last seen."""

    first_seen: dict[str, str]
    last_seen: str | None


@dataclass(frozen=True)
class Change:
    """A finding that appeared or disappeared, and what the history knows."""

    rule_id: str
    method: str
    path: str
    severity: str
    first_reported: str
    timeline: Timeline


@dataclass(frozen=True)
class History:
    """Two scans compared. `previous_at` is None for the first one recorded."""

    path: Path
    scans: int
    current_at: str
    previous_at: str | None
    new: list[Change]
    resolved: list[Change]
    # Rules that ran in the earlier scan and not in this one. Their findings
    # are neither new nor resolved -- they were not looked for.
    not_compared: list[str] = dataclass_field(default_factory=list)
    # The mirror: rules this scan ran and the previous one did not. Their
    # findings are held out of `new` for the same reason.
    started: list[str] = dataclass_field(default_factory=list)
    # Scan ordinals. Two scans a second apart carry the same timestamp, and a
    # header reading "07:00:55Z compared against 07:00:55Z" cannot say which is
    # which -- which is every run in CI, and every run while iterating.
    current_scan: int = 0
    previous_scan: int | None = None
    # The paths the two scans were given, when they are not the same paths.
    # Then neither list below is about one project changing over time.
    sources_then: list[str] = dataclass_field(default_factory=list)
    sources_now: list[str] = dataclass_field(default_factory=list)

    @property
    def sources_differ(self) -> bool:
        return bool(self.sources_then or self.sources_now)


def record(db_path: Path | str, index: Index, findings: Iterable[Finding],
           sources: list[str], ran: list[str] | None = None,
           when: str | None = None) -> int:
    """Write one scan and return its id.

    `ran` names the rules that actually evaluated. It is what keeps a
    misconfigured scan from reading as progress: point alibi at the code and
    forget the contracts, and SHADOW produces nothing -- indistinguishable, to
    a later comparison, from every shadow API having been closed.

    `when` exists so a test can place two scans on separate days without
    waiting for a clock to move.
    """
    path = Path(db_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SnapshotError(f"cannot create {path.parent}: "
                            f"{exc.strerror or exc}") from exc

    with _open(path) as conn:
        cursor = conn.execute(
            "INSERT INTO scan (at, sources, rules_recorded) VALUES (?, ?, ?)",
            (when or _now(), json.dumps(list(sources)), int(ran is not None)),
        )
        scan_id = int(cursor.lastrowid)

        # Protocol is part of the in-memory key but absent from history.
        # Stream rows and let the primary keys collapse duplicates. Target
        # just those keys so a malformed row still rolls back the whole scan.
        conn.executemany(
            "INSERT INTO sighting (scan_id, method, path, view) VALUES (?, ?, ?, ?) "
            "ON CONFLICT (scan_id, method, path, view) DO NOTHING",
            ((scan_id, entry.key.method, entry.key.path, view)
             for entry in index.entries.values() for view in entry.views),
        )
        conn.executemany(
            "INSERT INTO ran_rule (scan_id, rule_id) VALUES (?, ?) "
            "ON CONFLICT (scan_id, rule_id) DO NOTHING",
            ((scan_id, rule_id) for rule_id in ran or ()),
        )
        # Keep the first severity when a rule spans protocols. Findings
        # arrive worst first.
        conn.executemany(
            "INSERT INTO finding (scan_id, rule_id, method, path, severity) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (scan_id, rule_id, method, path) DO NOTHING",
            ((scan_id, f.rule_id, f.key.method, f.key.path, f.severity)
             for f in findings),
        )

    return scan_id


def history(db_path: Path | str) -> History:
    """Compare the two most recently recorded scans."""
    path = _existing(db_path)
    with _open(path) as conn:
        scans = conn.execute(
            "SELECT id, at, sources, rules_recorded FROM scan ORDER BY id DESC LIMIT 2"
        ).fetchall()
        if not scans:
            raise SnapshotError(f"{path} holds no scans yet.")

        total = int(conn.execute("SELECT count(*) FROM scan").fetchone()[0])
        current_id, current_at, current_sources, current_known = scans[0]

        # One scan is a baseline, not a comparison. Reporting all of its
        # findings as "new" would be the same overclaim the rules refuse to
        # make when a view is missing: nothing was compared, so nothing is new.
        if len(scans) == 1:
            return History(path=path, scans=total, current_at=current_at,
                           previous_at=None, new=[], resolved=[],
                           current_scan=total)

        previous_id, previous_at, previous_sources, previous_known = scans[1]

        # Every rule can run in both scans and the comparison still be
        # meaningless, if the two scans were not of the same thing. One
        # snapshot database holding two projects reports each one's findings
        # as the other's progress -- 134 resolved, because scan 2 was a
        # different repository. The sources are recorded; this is what for.
        then = _sources(previous_sources)
        now = _sources(current_sources)
        moved = set(then) != set(now)

        # A rule that ran before and not now compared nothing this time, so
        # its findings did not disappear -- nobody looked. Reporting them as
        # resolved would turn a forgotten `--` argument into a progress report.
        known = bool(current_known and previous_known)
        stopped, started = [], []
        if known:
            now_ran = _ran(conn, current_id)
            then_ran = _ran(conn, previous_id)
            stopped = sorted(then_ran - now_ran)
            started = sorted(now_ran - then_ran)

        return History(
            path=path,
            scans=total,
            current_at=current_at,
            previous_at=previous_at,
            current_scan=total,
            previous_scan=total - 1,
            new=_difference(conn, current_id, previous_id, known),
            resolved=_difference(conn, previous_id, current_id, known),
            not_compared=stopped,
            started=started,
            sources_then=then if moved else [],
            sources_now=now if moved else [],
        )


def _sources(recorded: str) -> list[str]:
    """The paths a scan was given. A row written by a future version may not
    hold a list, and a header that cannot be read is not worth an exception."""
    try:
        found = json.loads(recorded)
    except (TypeError, ValueError):
        return []
    return [str(item) for item in found] if isinstance(found, list) else []


def _ran(conn: sqlite3.Connection, scan_id: int) -> set[str]:
    rows = conn.execute(
        "SELECT rule_id FROM ran_rule WHERE scan_id = ?", (scan_id,)
    )
    return {row[0] for row in rows}


def timeline(db_path: Path | str, method: str, path: str) -> Timeline:
    """When an endpoint first appeared in each view, and when it was last seen."""
    with _open(_existing(db_path)) as conn:
        return _timeline(conn, method, path)


def _difference(conn: sqlite3.Connection, present: int, absent: int,
                rules_known: bool) -> list[Change]:
    """Findings recorded in one scan and not in the other.

    When both scans recorded their rules, filter to the intersection before
    looking up dates. A rule that just stopped can exclude thousands of rows.
    """
    rows = conn.execute(
        """
        SELECT f.rule_id, f.method, f.path, f.severity, reported.at
          FROM finding f
          JOIN scan reported ON reported.id = (
               SELECT min(seen.scan_id) FROM finding seen
                WHERE seen.rule_id = f.rule_id
                  AND seen.method = f.method AND seen.path = f.path)
         WHERE f.scan_id = :present
           AND NOT EXISTS (
               SELECT 1 FROM finding other
                WHERE other.scan_id = :absent
                  AND other.rule_id = f.rule_id
                  AND other.method  = f.method
                  AND other.path    = f.path)
           AND (:unrestricted OR f.rule_id IN (
               SELECT rule_id FROM ran_rule WHERE scan_id = :present
               INTERSECT
               SELECT rule_id FROM ran_rule WHERE scan_id = :absent))
         ORDER BY f.path, f.method, f.rule_id
        """,
        {"present": present, "absent": absent, "unrestricted": not rules_known},
    )

    return [
        Change(
            rule_id=rule_id,
            method=method,
            path=path,
            severity=severity,
            first_reported=first_reported,
            timeline=_timeline(conn, method, path),
        )
        for rule_id, method, path, severity, first_reported in rows
    ]


def _timeline(conn: sqlite3.Connection, method: str, path: str) -> Timeline:
    # Compute both bounds in one pass. A correlated minimum for each
    # sighting rereads the same endpoint's entire history once per row.
    rows = conn.execute(
        """
        SELECT bounds.view, first.at, last.id, last.at
          FROM (
              SELECT view, min(scan_id) AS first_id, max(scan_id) AS last_id
                FROM sighting
               WHERE method = ? AND path = ?
               GROUP BY view
          ) bounds
          JOIN scan first ON first.id = bounds.first_id
          JOIN scan last ON last.id = bounds.last_id
         ORDER BY bounds.view
        """,
        (method, path),
    )
    first_seen = {}
    last_id = last_seen = None
    for view, first, scan_id, at in rows:
        first_seen[view] = first
        if last_id is None or scan_id > last_id:
            last_id, last_seen = scan_id, at
    return Timeline(first_seen=first_seen, last_seen=last_seen)


def _existing(db_path: Path | str) -> Path:
    path = Path(db_path)
    if not path.exists():
        raise SnapshotError(
            f"no snapshot database at {path}. Record one with "
            f"`alibi scan <source> --snapshot {path}`."
        )
    # Before `_open`, which lays the schema down: `alibi history` on a 0-byte
    # file wrote 49 KB into it, and a read should not change what it reads.
    if path.is_file() and path.stat().st_size == 0:
        raise SnapshotError(f"{path} holds no scans yet.")
    return path


@contextmanager
def _open(path: Path) -> Iterator[sqlite3.Connection]:
    """A connection that commits on the way out and closes either way.

    `sqlite3.Connection` is its own context manager, but that one only ends the
    transaction -- it leaves the connection open.
    """
    # Inside the handler: a directory, or a path nobody can write, fails
    # here rather than on the first statement.
    try:
        conn = sqlite3.connect(path)
    except sqlite3.DatabaseError as exc:
        raise SnapshotError(f"cannot open {path}: {exc}") from exc
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        # No marker is a new database only when nothing else is in it. A
        # file holding some other program's tables is the wrong path, and
        # `alibi history` aimed at one used to add six tables of its own --
        # a `meta` table of its own included, since that name is common.
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        if tables and ("meta" not in tables or conn.execute(
                "SELECT 1 FROM meta WHERE key = 'schema_version'").fetchone() is None):
            raise SnapshotError(f"{path} is a database, but not an alibi "
                                f"snapshot -- refusing to write to it.")
        conn.executescript(_META_SCHEMA)
        _check_version(conn, path)
        conn.executescript(_SCHEMA)
        with conn:
            yield conn
    except sqlite3.DatabaseError as exc:
        # Almost always the wrong path: `alibi history` aimed at a report, a
        # config file, or a directory. A stack trace would not say that.
        raise SnapshotError(f"{path} is not a readable alibi snapshot: {exc}") from exc
    finally:
        conn.close()


def _check_version(conn: sqlite3.Connection, path: Path) -> None:
    row = conn.execute(
        "SELECT value FROM meta WHERE key = 'schema_version'"
    ).fetchone()

    if row is None:
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        conn.commit()
        return

    found = row[0]
    if found != str(SCHEMA_VERSION):
        raise SnapshotError(
            f"{path} was written at schema version {found}, and this alibi "
            f"speaks version {SCHEMA_VERSION}. A snapshot is a record of past "
            f"scans, so it is refused rather than reinterpreted -- delete it "
            f"to start a new history, or use the alibi that wrote it."
        )


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
