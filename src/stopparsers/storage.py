"""SQLite state for CPU monitoring, incidents, proposals, and bans."""

import hashlib
import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import closing, contextmanager, suppress
from dataclasses import asdict, dataclass
from itertools import chain
from pathlib import Path
from typing import Any

from stopparsers.config import StorageConfig, TriggerConfig
from stopparsers.cpu import CpuSample, CpuSnapshot, CpuTracker, Streak
from stopparsers.detector import Analysis
from stopparsers.logreader import WindowReport

SCHEMA_VERSION = "2"

_SCHEMA_V1 = (
    """CREATE TABLE cpu_samples (
        start INTEGER NOT NULL, end INTEGER NOT NULL, busy REAL NOT NULL,
        iowait REAL NOT NULL, steal REAL NOT NULL, groups_json TEXT NOT NULL
    )""",
    "CREATE INDEX sample_time ON cpu_samples(end)",
    """CREATE TABLE incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT, started_at INTEGER NOT NULL,
        opened_at INTEGER NOT NULL, closed_at INTEGER, groups_json TEXT NOT NULL
    )""",
    "CREATE UNIQUE INDEX one_active ON incidents((1)) WHERE closed_at IS NULL",
    "CREATE INDEX incident_closed ON incidents(closed_at)",
    """CREATE TABLE analyses (
        incident_id INTEGER PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
        complete INTEGER NOT NULL, reasons_json TEXT NOT NULL,
        bytes_read INTEGER NOT NULL, lines_total INTEGER NOT NULL, lines_unparsed INTEGER NOT NULL,
        requests INTEGER NOT NULL, filter_requests INTEGER NOT NULL,
        filter_2xx INTEGER NOT NULL, filter_3xx INTEGER NOT NULL,
        filter_blocked INTEGER NOT NULL, filter_5xx INTEGER NOT NULL,
        ips_total INTEGER NOT NULL, ips_with_filters INTEGER NOT NULL, excluded_json TEXT NOT NULL
    )""",
    """CREATE TABLE candidates (
        incident_id INTEGER NOT NULL REFERENCES analyses(incident_id) ON DELETE CASCADE,
        ip TEXT NOT NULL, filter_requests INTEGER NOT NULL, combos INTEGER NOT NULL,
        multi_value INTEGER NOT NULL, s2xx INTEGER NOT NULL, s3xx INTEGER NOT NULL,
        blocked INTEGER NOT NULL, s5xx INTEGER NOT NULL, static INTEGER NOT NULL,
        total INTEGER NOT NULL, first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL,
        weak_reason TEXT, PRIMARY KEY (incident_id, ip)
    )""",
)

_SCHEMA_V2 = (
    """CREATE TABLE proposals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        token TEXT NOT NULL UNIQUE,
        ips_hash TEXT NOT NULL,
        ips_json TEXT NOT NULL,
        chat_id INTEGER NOT NULL,
        message_id INTEGER,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        status TEXT NOT NULL
    )""",
    "CREATE INDEX proposals_incident ON proposals(incident_id)",
    "CREATE INDEX proposals_status_exp ON proposals(status, expires_at)",
    """CREATE TABLE decisions (
        proposal_id INTEGER PRIMARY KEY REFERENCES proposals(id) ON DELETE CASCADE,
        decision TEXT NOT NULL,
        user_id INTEGER,
        update_id INTEGER,
        decided_at INTEGER NOT NULL
    )""",
    """CREATE TABLE batches (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        proposal_id INTEGER UNIQUE REFERENCES proposals(id) ON DELETE SET NULL,
        incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
        applied_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        ip_count INTEGER NOT NULL,
        removed_at INTEGER
    )""",
    """CREATE TABLE bans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        batch_id INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
        ip TEXT NOT NULL,
        applied_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        removed_at INTEGER,
        remove_reason TEXT
    )""",
    "CREATE UNIQUE INDEX one_active_ban ON bans(ip) WHERE removed_at IS NULL",
    "CREATE INDEX bans_expires ON bans(expires_at)",
    """CREATE TABLE tg_updates (
        update_id INTEGER PRIMARY KEY,
        processed_at INTEGER NOT NULL
    )""",
    """CREATE TABLE audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        action TEXT NOT NULL,
        actor TEXT NOT NULL,
        details_json TEXT NOT NULL
    )""",
    "CREATE INDEX audit_ts ON audit(ts)",
)


def compute_ips_hash(ips: Sequence[str]) -> str:
    """Return a deterministic SHA-256 hex digest for a list of IP strings."""
    canonical = "\n".join(sorted(ips)).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _migrate(db: sqlite3.Connection) -> None:
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        row = db.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        if row is None:
            for statement in (*_SCHEMA_V1, *_SCHEMA_V2):
                db.execute(statement)
            db.execute("INSERT INTO meta VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
        elif row[0] == "1":
            for statement in _SCHEMA_V2:
                db.execute(statement)
            db.execute("UPDATE meta SET value = ? WHERE key = 'schema_version'", (SCHEMA_VERSION,))
        elif row[0] != SCHEMA_VERSION:
            raise sqlite3.DatabaseError("unsupported schema version")


@dataclass(frozen=True, slots=True)
class Incident:
    id: int
    started_at: int
    opened_at: int


@dataclass(frozen=True, slots=True)
class Proposal:
    id: int
    incident_id: int
    token: str
    ips_hash: str
    ips: tuple[str, ...]
    chat_id: int
    message_id: int | None
    created_at: int
    expires_at: int
    status: str


@dataclass(frozen=True, slots=True)
class Batch:
    id: int
    proposal_id: int | None
    incident_id: int | None
    applied_at: int
    expires_at: int
    ip_count: int


@dataclass(frozen=True, slots=True)
class BanRecord:
    id: int
    batch_id: int
    ip: str
    applied_at: int
    expires_at: int


class Storage:
    def __init__(self, db: sqlite3.Connection, retention_days: int) -> None:
        self.db = db
        self._retention = retention_days * 86400

    def active_incident(self) -> Incident | None:
        row = self.db.execute(
            "SELECT id, started_at, opened_at FROM incidents WHERE closed_at IS NULL"
        ).fetchone()
        return Incident(*row) if row else None

    def incident_context(self, incident_id: int) -> tuple[float, float, float, dict[str, float]]:
        """Return (busy, iowait, steal, groups) recorded when the incident opened."""
        row = self.db.execute(
            "SELECT opened_at, groups_json FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        if row is None:
            return 0.0, 0.0, 0.0, {}
        opened_at, groups_json = row
        groups: dict[str, float] = json.loads(groups_json) if groups_json else {}
        sample = self.db.execute(
            "SELECT busy, iowait, steal FROM cpu_samples WHERE end = ? LIMIT 1",
            (opened_at,),
        ).fetchone()
        if sample is None:
            return 0.0, 0.0, 0.0, groups
        return float(sample[0]), float(sample[1]), float(sample[2]), groups

    def has_analysis(self, incident_id: int) -> bool:
        row = self.db.execute(
            "SELECT 1 FROM analyses WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        return row is not None

    def load_tracker(self, trigger: TriggerConfig) -> CpuTracker:
        row = self.db.execute("SELECT value FROM meta WHERE key = 'cpu_state'").fetchone()
        if row is None:
            return CpuTracker(trigger)
        data = json.loads(row[0])
        previous = data["previous"]
        if not previous or data["trigger"] != asdict(trigger):
            return CpuTracker(trigger)
        previous["ticks"] = tuple(previous["ticks"])
        streak = Streak(**data["streak"]) if data["streak"] else None
        return CpuTracker(trigger, CpuSnapshot(**previous), streak)

    def record(
        self,
        tracker: CpuTracker,
        sample: CpuSample | None,
        groups: dict[str, float],
        active: Incident | None,
        transition_start: int | None,
    ) -> Incident | None:
        """Commit the checkpoint, sample and possible transition together."""
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO meta VALUES ('cpu_state', ?)",
                (json.dumps(asdict(tracker)),),
            )
            if sample is None:
                return active
            cutoff = sample.end - self._retention
            self.db.execute("DELETE FROM cpu_samples WHERE end < ?", (cutoff,))
            self.db.execute("DELETE FROM incidents WHERE closed_at < ?", (cutoff,))
            self.db.execute(
                "DELETE FROM bans WHERE (removed_at IS NOT NULL AND removed_at < ?) "
                "OR (removed_at IS NULL AND expires_at < ?)",
                (cutoff, cutoff),
            )
            self.db.execute(
                "DELETE FROM batches WHERE expires_at < ? "
                "AND NOT EXISTS (SELECT 1 FROM bans WHERE bans.batch_id = batches.id)",
                (cutoff,),
            )
            self.db.execute("DELETE FROM tg_updates WHERE processed_at < ?", (cutoff,))
            self.db.execute("DELETE FROM audit WHERE ts < ?", (cutoff,))
            usage = json.dumps(groups)
            self.db.execute(
                "INSERT INTO cpu_samples VALUES (?, ?, ?, ?, ?, ?)",
                (sample.start, sample.end, sample.busy, sample.iowait, sample.steal, usage),
            )
            if transition_start is None:
                return active
            if active is not None:
                self.db.execute(
                    "UPDATE incidents SET closed_at = ? WHERE id = ?", (sample.end, active.id)
                )
                return None
            cursor = self.db.execute(
                "INSERT INTO incidents (started_at, opened_at, groups_json) VALUES (?, ?, ?)",
                (transition_start, sample.end, usage),
            )
            return Incident(cursor.lastrowid, transition_start, sample.end)

    def save_analysis(self, incident_id: int, analysis: Analysis, report: WindowReport) -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO analyses VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    incident_id,
                    report.complete,
                    json.dumps(report.reasons),
                    report.bytes_read,
                    report.lines_total,
                    report.lines_unparsed,
                    analysis.requests,
                    analysis.filter_requests,
                    analysis.filter_2xx,
                    analysis.filter_3xx,
                    analysis.filter_blocked,
                    analysis.filter_5xx,
                    analysis.ips_total,
                    analysis.ips_with_filters,
                    json.dumps(analysis.excluded_counts()),
                ),
            )
            self.db.executemany(
                "INSERT INTO candidates VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    (
                        incident_id,
                        c.ip,
                        c.filter_requests,
                        c.combos,
                        c.multi_value,
                        c.s2xx,
                        c.s3xx,
                        c.blocked,
                        c.s5xx,
                        c.static,
                        c.total,
                        c.first_ts,
                        c.last_ts,
                        c.weak_reason,
                    )
                    for c in chain(analysis.candidates, analysis.weak)
                ),
            )

    def create_proposal(
        self,
        *,
        incident_id: int,
        token: str,
        ips: Sequence[str],
        chat_id: int,
        message_id: int | None,
        created_at: int,
        expires_at: int,
    ) -> Proposal:
        ip_tuple = tuple(ips)
        ips_hash = compute_ips_hash(ip_tuple)
        with self.db:
            cursor = self.db.execute(
                """INSERT INTO proposals
                (incident_id, token, ips_hash, ips_json, chat_id, message_id,
                 created_at, expires_at, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')""",
                (
                    incident_id,
                    token,
                    ips_hash,
                    json.dumps(ip_tuple),
                    chat_id,
                    message_id,
                    created_at,
                    expires_at,
                ),
            )
            proposal_id = cursor.lastrowid
        if proposal_id is None:
            raise RuntimeError("failed to insert proposal")
        return Proposal(
            id=proposal_id,
            incident_id=incident_id,
            token=token,
            ips_hash=ips_hash,
            ips=ip_tuple,
            chat_id=chat_id,
            message_id=message_id,
            created_at=created_at,
            expires_at=expires_at,
            status="pending",
        )

    def set_proposal_message(self, proposal_id: int, message_id: int) -> None:
        with self.db:
            self.db.execute(
                "UPDATE proposals SET message_id = ? WHERE id = ?", (message_id, proposal_id)
            )

    def _row_to_proposal(self, row: tuple[Any, ...]) -> Proposal:
        return Proposal(
            id=row[0],
            incident_id=row[1],
            token=row[2],
            ips_hash=row[3],
            ips=tuple(json.loads(row[4])),
            chat_id=row[5],
            message_id=row[6],
            created_at=row[7],
            expires_at=row[8],
            status=row[9],
        )

    def get_proposal_by_token(self, token: str) -> Proposal | None:
        row = self.db.execute(
            """SELECT id, incident_id, token, ips_hash, ips_json, chat_id, message_id,
               created_at, expires_at, status
               FROM proposals WHERE token = ?""",
            (token,),
        ).fetchone()
        return self._row_to_proposal(row) if row else None

    def pending_proposals(self, incident_id: int | None = None) -> list[Proposal]:
        if incident_id is None:
            rows = self.db.execute(
                """SELECT id, incident_id, token, ips_hash, ips_json, chat_id, message_id,
                   created_at, expires_at, status
                   FROM proposals WHERE status = 'pending' ORDER BY id"""
            ).fetchall()
        else:
            rows = self.db.execute(
                """SELECT id, incident_id, token, ips_hash, ips_json, chat_id, message_id,
                   created_at, expires_at, status
                   FROM proposals WHERE status = 'pending' AND incident_id = ? ORDER BY id""",
                (incident_id,),
            ).fetchall()
        return [self._row_to_proposal(r) for r in rows]

    def mark_proposal_status(self, proposal_id: int, status: str, decided_at: int) -> bool:
        with self.db:
            cur = self.db.execute(
                "UPDATE proposals SET status = ? WHERE id = ? AND status = 'pending'",
                (status, proposal_id),
            )
            if cur.rowcount == 0:
                return False
            self.db.execute(
                "INSERT INTO decisions (proposal_id, decision, user_id, update_id, decided_at) "
                "VALUES (?, ?, NULL, NULL, ?)",
                (proposal_id, status, decided_at),
            )
            return True

    def decide_proposal(
        self,
        *,
        proposal_id: int,
        decision: str,
        user_id: int,
        update_id: int,
        decided_at: int,
        ban_expires_at: int | None = None,
        ips_to_ban: Sequence[str] = (),
    ) -> tuple[bool, Batch | None, list[str]]:
        """Atomically record a user decision and, on 'yes', create batch and ban rows."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT incident_id, status, expires_at FROM proposals WHERE id = ?",
                (proposal_id,),
            ).fetchone()
            if row is None or row[1] != "pending":
                return False, None, []
            incident_id, _, prop_expires = row
            if decided_at > prop_expires:
                self.db.execute(
                    "UPDATE proposals SET status = 'expired' WHERE id = ?", (proposal_id,)
                )
                self.db.execute(
                    "INSERT INTO decisions VALUES (?, 'expired', NULL, NULL, ?)",
                    (proposal_id, decided_at),
                )
                return False, None, []

            self.db.execute("UPDATE proposals SET status = ? WHERE id = ?", (decision, proposal_id))
            self.db.execute(
                "INSERT INTO decisions VALUES (?, ?, ?, ?, ?)",
                (proposal_id, decision, user_id, update_id, decided_at),
            )
            if decision != "yes":
                return True, None, []

            if ban_expires_at is None:
                raise ValueError("ban_expires_at is required when decision is 'yes'")
            # Clear expired active rows first so unique index one_active_ban won't block re-ban.
            self.db.execute(
                "UPDATE bans SET removed_at = expires_at, remove_reason = 'expired' "
                "WHERE removed_at IS NULL AND expires_at <= ?",
                (decided_at,),
            )
            existing = {
                r[0]
                for r in self.db.execute(
                    "SELECT ip FROM bans WHERE removed_at IS NULL AND expires_at > ?",
                    (decided_at,),
                ).fetchall()
            }
            new_ips = [ip for ip in ips_to_ban if ip not in existing]
            cursor = self.db.execute(
                """INSERT INTO batches (proposal_id, incident_id, applied_at, expires_at, ip_count)
                VALUES (?, ?, ?, ?, ?)""",
                (proposal_id, incident_id, decided_at, ban_expires_at, len(new_ips)),
            )
            batch_id = cursor.lastrowid
            if batch_id is None:
                raise RuntimeError("failed to insert batch")
            if new_ips:
                self.db.executemany(
                    "INSERT INTO bans (batch_id, ip, applied_at, expires_at) VALUES (?, ?, ?, ?)",
                    [(batch_id, ip, decided_at, ban_expires_at) for ip in new_ips],
                )
            batch = Batch(
                id=batch_id,
                proposal_id=proposal_id,
                incident_id=incident_id,
                applied_at=decided_at,
                expires_at=ban_expires_at,
                ip_count=len(new_ips),
            )
            return True, batch, new_ips

    def active_bans(self, now: int) -> list[BanRecord]:
        rows = self.db.execute(
            """SELECT id, batch_id, ip, applied_at, expires_at
               FROM bans
               WHERE removed_at IS NULL AND expires_at > ?
               ORDER BY expires_at, ip""",
            (now,),
        ).fetchall()
        return [BanRecord(*r) for r in rows]

    def active_ban_ips(self, now: int) -> set[str]:
        rows = self.db.execute(
            "SELECT ip FROM bans WHERE removed_at IS NULL AND expires_at > ?", (now,)
        ).fetchall()
        return {r[0] for r in rows}

    def mark_bans_removed(self, ips: Sequence[str], now: int, reason: str) -> int:
        if not ips:
            return 0
        with self.db:
            total = 0
            for ip in ips:
                cur = self.db.execute(
                    "UPDATE bans SET removed_at = ?, remove_reason = ? "
                    "WHERE ip = ? AND removed_at IS NULL",
                    (now, reason, ip),
                )
                total += cur.rowcount
            return total

    def batch_active_ips(self, batch_id: int) -> list[str]:
        rows = self.db.execute(
            "SELECT ip FROM bans WHERE batch_id = ? AND removed_at IS NULL ORDER BY ip",
            (batch_id,),
        ).fetchall()
        return [r[0] for r in rows]

    def mark_batch_removed(self, batch_id: int, now: int, reason: str) -> list[str]:
        with self.db:
            rows = self.db.execute(
                "SELECT ip FROM bans WHERE batch_id = ? AND removed_at IS NULL",
                (batch_id,),
            ).fetchall()
            ips = [r[0] for r in rows]
            if ips:
                self.db.execute(
                    "UPDATE bans SET removed_at = ?, remove_reason = ? "
                    "WHERE batch_id = ? AND removed_at IS NULL",
                    (now, reason, batch_id),
                )
            self.db.execute(
                "UPDATE batches SET removed_at = ? WHERE id = ? AND removed_at IS NULL",
                (now, batch_id),
            )
            return ips

    def mark_all_bans_removed(self, now: int, reason: str) -> int:
        with self.db:
            cur = self.db.execute(
                "UPDATE bans SET removed_at = ?, remove_reason = ? WHERE removed_at IS NULL",
                (now, reason),
            )
            self.db.execute(
                "UPDATE batches SET removed_at = ? WHERE removed_at IS NULL",
                (now,),
            )
            return cur.rowcount

    def is_tg_update_processed(self, update_id: int) -> bool:
        row = self.db.execute(
            "SELECT 1 FROM tg_updates WHERE update_id = ?", (update_id,)
        ).fetchone()
        return row is not None

    def record_tg_update(self, update_id: int, now: int) -> None:
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO tg_updates (update_id, processed_at) VALUES (?, ?)",
                (update_id, now),
            )

    def last_tg_update_id(self) -> int | None:
        row = self.db.execute("SELECT MAX(update_id) FROM tg_updates").fetchone()
        return row[0] if row and row[0] is not None else None

    def add_audit(self, ts: int, action: str, actor: str, details: dict[str, Any]) -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO audit (ts, action, actor, details_json) VALUES (?, ?, ?, ?)",
                (ts, action, actor, json.dumps(details, ensure_ascii=False)),
            )


@contextmanager
def open_storage(cfg: StorageConfig) -> Iterator[Storage]:
    if cfg.path != ":memory:":
        path = Path(cfg.path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Candidate IPs should be private even in a shared parent directory.
        with suppress(FileExistsError):
            path.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(cfg.path)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        _migrate(db)
        yield Storage(db, cfg.retention_days)
