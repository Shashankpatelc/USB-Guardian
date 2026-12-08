"""Repositories: all SQL lives here, detached from Flask and from Linux APIs."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta
from typing import Any

from usbguardian.core.models import (
    Alert,
    AlertSeverity,
    AlertStatus,
    QuarantinedFile,
    ScanResult,
    TrustRecord,
    TrustState,
    USBDevice,
)
from usbguardian.core.util import (
    isoformat_z,
    json_dumps,
    json_loads,
    parse_iso8601,
    utcnow,
)
from usbguardian.database.db import Database


def _bool(value: Any) -> int:
    return 1 if value else 0


class DeviceRepository:
    def __init__(self, db: Database):
        self.db = db

    def upsert(
        self,
        device: USBDevice,
        fingerprint: str,
        *,
        identity_complete: bool,
        serial_quality: str,
        risk_score: int,
        risk_level: str,
        connected: bool = True,
    ) -> None:
        now = isoformat_z(utcnow())
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO devices (fingerprint, vendor_id, product_id, serial, manufacturer, product,
                    bcd_device, interface_classes, interfaces, device_class, port_path, sysfs_path,
                    identity_complete, serial_quality, risk_score, risk_level, first_seen, last_seen, connected,
                    last_mount_point, block_device, simulated)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    manufacturer = excluded.manufacturer,
                    product = excluded.product,
                    bcd_device = excluded.bcd_device,
                    interface_classes = excluded.interface_classes,
                    interfaces = excluded.interfaces,
                    device_class = excluded.device_class,
                    port_path = excluded.port_path,
                    sysfs_path = excluded.sysfs_path,
                    identity_complete = excluded.identity_complete,
                    serial_quality = excluded.serial_quality,
                    risk_score = excluded.risk_score,
                    risk_level = excluded.risk_level,
                    last_seen = excluded.last_seen,
                    connected = excluded.connected,
                    last_mount_point = excluded.last_mount_point,
                    block_device = excluded.block_device,
                    simulated = excluded.simulated
                """,
                (
                    fingerprint,
                    device.vendor_id,
                    device.product_id,
                    device.serial,
                    device.manufacturer,
                    device.product,
                    device.bcd_device,
                    json_dumps(device.interface_classes),
                    json_dumps([i.to_dict() for i in device.interfaces]),
                    device.device_class.value,
                    device.port_path,
                    device.sysfs_path,
                    _bool(identity_complete),
                    serial_quality,
                    risk_score,
                    risk_level,
                    now,
                    now,
                    _bool(connected),
                    device.mount_point,
                    device.block_device,
                    _bool(device.simulated),
                ),
            )

    def set_connected(self, fingerprint: str, connected: bool) -> None:
        with self.db.session() as conn:
            conn.execute(
                "UPDATE devices SET connected = ?, last_seen = ? WHERE fingerprint = ?",
                (_bool(connected), isoformat_z(utcnow()), fingerprint),
            )

    def mark_seen(self, fingerprint: str, *, mount_point: str | None = None, block_device: str | None = None) -> None:
        with self.db.session() as conn:
            conn.execute(
                "UPDATE devices SET last_seen = ?, connected = 1, last_mount_point = COALESCE(?, last_mount_point),"
                " block_device = COALESCE(?, block_device) WHERE fingerprint = ?",
                (isoformat_z(utcnow()), mount_point, block_device, fingerprint),
            )

    def get(self, fingerprint: str) -> dict[str, Any] | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT * FROM devices WHERE fingerprint = ?", (fingerprint,)).fetchone()
            return dict(row) if row else None

    def list(self, *, connected: bool | None = None, limit: int = 500) -> list[dict[str, Any]]:
        query = "SELECT * FROM devices"
        params: list[Any] = []
        if connected is not None:
            query += " WHERE connected = ?"
            params.append(_bool(connected))
        query += " ORDER BY last_seen DESC LIMIT ?"
        params.append(int(limit))
        with self.db.reader() as conn:
            return [dict(row) for row in conn.execute(query, params)]

    def delete(self, fingerprint: str) -> bool:
        with self.db.session() as conn:
            cursor = conn.execute("DELETE FROM devices WHERE fingerprint = ?", (fingerprint,))
            return cursor.rowcount > 0

    def count(self, *, connected: bool | None = None) -> int:
        with self.db.reader() as conn:
            if connected is None:
                return conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            return conn.execute("SELECT COUNT(*) FROM devices WHERE connected = ?", (_bool(connected),)).fetchone()[0]

    def serial_counts(self) -> dict[str, int]:
        with self.db.reader() as conn:
            rows = conn.execute(
                "SELECT LOWER(serial) AS serial, COUNT(*) AS n FROM devices "
                "WHERE serial IS NOT NULL AND serial != '' GROUP BY LOWER(serial) HAVING n > 1"
            ).fetchall()
            return {row["serial"]: row["n"] for row in rows}


class TrustRepository:
    def __init__(self, db: Database):
        self.db = db

    def get(self, fingerprint: str) -> TrustRecord | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT * FROM trust WHERE fingerprint = ?", (fingerprint,)).fetchone()
        return self._to_record(row)

    def _to_record(self, row: sqlite3.Row | None) -> TrustRecord | None:
        if row is None:
            return None
        return TrustRecord(
            id=row["id"],
            fingerprint=row["fingerprint"],
            vendor_id=row["vendor_id"],
            product_id=row["product_id"],
            serial=row["serial"],
            state=TrustState(row["state"]),
            granted_by=row["granted_by"],
            granted_at=row["granted_at"],
            expires_at=row["expires_at"],
            revoked_at=row["revoked_at"],
            label=row["label"],
            notes=row["notes"],
            identity_complete=bool(row["identity_complete"]),
            last_device_name=row["last_device_name"],
        )

    def upsert(self, record: TrustRecord) -> TrustRecord:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO trust (fingerprint, vendor_id, product_id, serial, state, granted_by, granted_at,
                    expires_at, revoked_at, label, notes, identity_complete, last_device_name)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    state = excluded.state,
                    granted_by = excluded.granted_by,
                    granted_at = excluded.granted_at,
                    expires_at = excluded.expires_at,
                    revoked_at = excluded.revoked_at,
                    label = COALESCE(excluded.label, trust.label),
                    notes = COALESCE(excluded.notes, trust.notes),
                    identity_complete = excluded.identity_complete,
                    last_device_name = COALESCE(excluded.last_device_name, trust.last_device_name)
                """,
                (
                    record.fingerprint,
                    record.vendor_id,
                    record.product_id,
                    record.serial,
                    record.state.value,
                    record.granted_by,
                    record.granted_at,
                    record.expires_at,
                    record.revoked_at,
                    record.label,
                    record.notes,
                    _bool(record.identity_complete),
                    record.last_device_name,
                ),
            )
            row = conn.execute("SELECT * FROM trust WHERE fingerprint = ?", (record.fingerprint,)).fetchone()
        created = self._to_record(row)
        assert created is not None
        return created

    def delete(self, fingerprint: str) -> bool:
        with self.db.session() as conn:
            cursor = conn.execute("DELETE FROM trust WHERE fingerprint = ?", (fingerprint,))
            return cursor.rowcount > 0

    def list(self, *, state: TrustState | None = None, limit: int = 500) -> list[TrustRecord]:
        query = "SELECT * FROM trust"
        params: list[Any] = []
        if state is not None:
            query += " WHERE state = ?"
            params.append(state.value)
        query += " ORDER BY granted_at DESC LIMIT ?"
        params.append(int(limit))
        with self.db.reader() as conn:
            rows = conn.execute(query, params).fetchall()
        return [r for r in (self._to_record(row) for row in rows) if r is not None]

    def trusted(self) -> list[TrustRecord]:
        return self.list(state=TrustState.TRUSTED, limit=10000)

    def temporary(self) -> list[TrustRecord]:
        return self.list(state=TrustState.TEMPORARY, limit=10000)

    def blocked(self) -> list[TrustRecord]:
        return self.list(state=TrustState.BLOCKED, limit=10000)

    def expire_temporary(self, *, now: datetime | None = None) -> list[TrustRecord]:
        """Mark expired temporary authorisations as untrusted. Returns the changed rows."""

        reference = now or utcnow()
        changed: list[TrustRecord] = []
        for record in self.temporary():
            expires = parse_iso8601(record.expires_at)
            if expires is not None and expires <= reference:
                with self.db.session() as conn:
                    conn.execute(
                        "UPDATE trust SET state = 'untrusted', revoked_at = ?, notes = COALESCE(notes,'') || ? "
                        "WHERE fingerprint = ? AND state = 'temporary'",
                        (isoformat_z(reference), f"\n[{isoformat_z(reference)}] expired automatically", record.fingerprint),
                    )
                refreshed = self.get(record.fingerprint)
                if refreshed:
                    changed.append(refreshed)
        return changed

    def counts(self) -> dict[str, int]:
        out = {"trusted": 0, "temporary": 0, "blocked": 0, "pending": 0}
        with self.db.reader() as conn:
            for state in list(out):
                out[state] = conn.execute("SELECT COUNT(*) FROM trust WHERE state = ?", (state,)).fetchone()[0]
        return out


class EventRepository:
    def __init__(self, db: Database):
        self.db = db

    def add(
        self,
        event_type: str,
        message: str,
        *,
        severity: str = "info",
        fingerprint: str | None = None,
        device_name: str | None = None,
        actor: str | None = None,
        metadata: dict[str, Any] | None = None,
        ts: datetime | None = None,
    ) -> int:
        with self.db.session() as conn:
            cursor = conn.execute(
                "INSERT INTO events (ts, type, severity, fingerprint, device_name, message, actor, metadata)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (
                    isoformat_z(ts or utcnow()),
                    event_type,
                    severity,
                    fingerprint,
                    device_name,
                    message,
                    actor,
                    json_dumps(metadata or {}),
                ),
            )
            return int(cursor.lastrowid or 0)

    def list(
        self,
        *,
        limit: int = 100,
        event_type: str | None = None,
        fingerprint: str | None = None,
        since: datetime | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM events WHERE 1=1"
        params: list[Any] = []
        if event_type:
            query += " AND type = ?"
            params.append(event_type)
        if fingerprint:
            query += " AND fingerprint = ?"
            params.append(fingerprint)
        if since:
            query += " AND ts >= ?"
            params.append(isoformat_z(since))
        query += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        with self.db.reader() as conn:
            rows = [dict(row) for row in conn.execute(query, params)]
        for row in rows:
            row["metadata"] = json_loads(row.get("metadata"), {})
        return rows

    def count_by_type(self, *, since: datetime | None = None) -> dict[str, int]:
        query = "SELECT type, COUNT(*) AS n FROM events"
        params: list[Any] = []
        if since:
            query += " WHERE ts >= ?"
            params.append(isoformat_z(since))
        query += " GROUP BY type"
        with self.db.reader() as conn:
            return {row["type"]: row["n"] for row in conn.execute(query, params)}

    def activity_series(self, *, days: int = 7) -> list[dict[str, Any]]:
        since = utcnow() - timedelta(days=days - 1)
        with self.db.reader() as conn:
            rows = conn.execute(
                "SELECT substr(ts, 1, 10) AS day, COUNT(*) AS n FROM events WHERE ts >= ? GROUP BY day ORDER BY day",
                (isoformat_z(since),),
            ).fetchall()
        counts = {row["day"]: row["n"] for row in rows}
        out = []
        for offset in range(days):
            day = (since + timedelta(days=offset)).date().isoformat()
            out.append({"day": day, "count": counts.get(day, 0)})
        return out


class AlertRepository:
    def __init__(self, db: Database):
        self.db = db

    def _to_alert(self, row: sqlite3.Row) -> Alert:
        return Alert(
            id=row["id"],
            severity=AlertSeverity(row["severity"]),
            kind=row["kind"],
            title=row["title"],
            message=row["message"],
            fingerprint=row["fingerprint"],
            device_name=row["device_name"],
            status=AlertStatus(row["status"]),
            created_at=row["created_at"],
            acknowledged_at=row["acknowledged_at"],
            acknowledged_by=row["acknowledged_by"],
            resolved_at=row["resolved_at"],
            resolved_by=row["resolved_by"],
            resolution_note=row["resolution_note"],
            metadata=json_loads(row["metadata"], {}),
        )

    def raise_alert(
        self,
        *,
        severity: AlertSeverity | str,
        kind: str,
        title: str,
        message: str,
        fingerprint: str | None = None,
        device_name: str | None = None,
        metadata: dict[str, Any] | None = None,
        dedupe_open: bool = True,
    ) -> Alert:
        severity_value = severity.value if isinstance(severity, AlertSeverity) else str(severity)
        if dedupe_open and fingerprint:
            with self.db.reader() as conn:
                existing = conn.execute(
                    "SELECT * FROM alerts WHERE fingerprint = ? AND kind = ? AND status IN ('open','acknowledged')"
                    " ORDER BY id DESC LIMIT 1",
                    (fingerprint, kind),
                ).fetchone()
            if existing:
                return self._to_alert(existing)
        now = isoformat_z(utcnow())
        with self.db.session() as conn:
            cursor = conn.execute(
                "INSERT INTO alerts (severity, kind, title, message, fingerprint, device_name, status, created_at, metadata)"
                " VALUES (?,?,?,?,?,?,'open',?,?)",
                (severity_value, kind, title, message, fingerprint, device_name, now, json_dumps(metadata or {})),
            )
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return self._to_alert(row)

    def get(self, alert_id: int) -> Alert | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return self._to_alert(row) if row else None

    def list(
        self,
        *,
        status: AlertStatus | None = None,
        severity: AlertSeverity | None = None,
        limit: int = 200,
    ) -> list[Alert]:
        query = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if status is not None:
            query += " AND status = ?"
            params.append(status.value)
        if severity is not None:
            query += " AND severity = ?"
            params.append(severity.value)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        with self.db.reader() as conn:
            return [self._to_alert(row) for row in conn.execute(query, params)]

    def acknowledge(self, alert_id: int, actor: str) -> Alert | None:
        now = isoformat_z(utcnow())
        with self.db.session() as conn:
            conn.execute(
                "UPDATE alerts SET status = 'acknowledged', acknowledged_at = ?, acknowledged_by = ? "
                "WHERE id = ? AND status = 'open'",
                (now, actor, alert_id),
            )
        return self.get(alert_id)

    def resolve(self, alert_id: int, actor: str, note: str | None) -> Alert | None:
        now = isoformat_z(utcnow())
        with self.db.session() as conn:
            conn.execute(
                "UPDATE alerts SET status = 'resolved', resolved_at = ?, resolved_by = ?, resolution_note = ?,"
                " acknowledged_at = COALESCE(acknowledged_at, ?), acknowledged_by = COALESCE(acknowledged_by, ?) "
                "WHERE id = ? AND status != 'resolved'",
                (now, actor, note, now, actor, alert_id),
            )
        return self.get(alert_id)

    def counts(self) -> dict[str, int]:
        with self.db.reader() as conn:
            rows = conn.execute("SELECT status, COUNT(*) AS n FROM alerts GROUP BY status").fetchall()
        out = {"open": 0, "acknowledged": 0, "resolved": 0, "total": 0}
        for row in rows:
            out[row["status"]] = row["n"]
            out["total"] += row["n"]
        return out

    def severity_counts(self) -> dict[str, int]:
        out = {level.value: 0 for level in AlertSeverity}
        with self.db.reader() as conn:
            rows = conn.execute(
                "SELECT severity, COUNT(*) AS n FROM alerts WHERE status != 'resolved' GROUP BY severity"
            ).fetchall()
        for row in rows:
            out[row["severity"]] = row["n"]
        return out

    def resolve_for_device(self, fingerprint: str, actor: str, note: str) -> int:
        now = isoformat_z(utcnow())
        with self.db.session() as conn:
            cursor = conn.execute(
                "UPDATE alerts SET status = 'resolved', resolved_at = ?, resolved_by = ?, resolution_note = ?,"
                " acknowledged_at = COALESCE(acknowledged_at, ?), acknowledged_by = COALESCE(acknowledged_by, ?) "
                "WHERE fingerprint = ? AND status != 'resolved'",
                (now, actor, note, now, actor, fingerprint),
            )
            return cursor.rowcount


class ScanRepository:
    def __init__(self, db: Database):
        self.db = db

    def add(self, result: ScanResult) -> int:
        with self.db.session() as conn:
            cursor = conn.execute(
                "INSERT INTO scans (fingerprint, engine, status, started_at, finished_at, files_scanned,"
                " threats_found, mount_point, error, details, triggered_by, duration_seconds)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    result.fingerprint,
                    result.engine.value,
                    result.status.value,
                    result.started_at,
                    result.finished_at,
                    result.files_scanned,
                    result.threats_found,
                    result.mount_point,
                    result.error,
                    json_dumps(result.details),
                    result.triggered_by,
                    result.duration_seconds,
                ),
            )
            return int(cursor.lastrowid or 0)

    def latest_for_device(self, fingerprint: str) -> dict[str, Any] | None:
        with self.db.reader() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE fingerprint = ? ORDER BY id DESC LIMIT 1", (fingerprint,)
            ).fetchone()
        if not row:
            return None
        out = dict(row)
        out["details"] = json_loads(out.get("details"), [])
        return out

    def list(self, *, limit: int = 100, status: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM scans"
        params: list[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        with self.db.reader() as conn:
            rows = [dict(row) for row in conn.execute(query, params)]
        for row in rows:
            row["details"] = json_loads(row.get("details"), [])
        return rows

    def status_map(self) -> dict[str, dict[str, Any]]:
        with self.db.reader() as conn:
            rows = conn.execute(
                "SELECT s.* FROM scans s JOIN (SELECT fingerprint, MAX(id) AS id FROM scans GROUP BY fingerprint) m"
                " ON s.id = m.id"
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            item = dict(row)
            item["details"] = json_loads(item.get("details"), [])
            out[item["fingerprint"]] = item
        return out

    def counts(self) -> dict[str, int]:
        with self.db.reader() as conn:
            rows = conn.execute("SELECT status, COUNT(*) AS n FROM scans GROUP BY status").fetchall()
        out = {key: 0 for key in ("clean", "threats_found", "error", "running", "pending", "unavailable", "not_scanned")}
        for row in rows:
            out[row["status"]] = row["n"]
        return out


class QuarantineRepository:
    def __init__(self, db: Database):
        self.db = db

    def add(self, item: QuarantinedFile) -> int:
        with self.db.session() as conn:
            cursor = conn.execute(
                "INSERT INTO quarantine (fingerprint, original_path, stored_name, sha256, size, detection,"
                " engine, status, quarantined_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    item.fingerprint,
                    item.original_path,
                    item.stored_name,
                    item.sha256,
                    item.size,
                    item.detection,
                    item.engine,
                    item.status,
                    item.quarantined_at or isoformat_z(utcnow()),
                ),
            )
            return int(cursor.lastrowid or 0)

    def get(self, item_id: int) -> QuarantinedFile | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT * FROM quarantine WHERE id = ?", (item_id,)).fetchone()
        return self._to_item(row)

    def _to_item(self, row: sqlite3.Row | None) -> QuarantinedFile | None:
        if row is None:
            return None
        return QuarantinedFile(
            id=row["id"],
            fingerprint=row["fingerprint"],
            original_path=row["original_path"],
            stored_name=row["stored_name"],
            sha256=row["sha256"],
            size=row["size"],
            detection=row["detection"],
            engine=row["engine"],
            status=row["status"],
            quarantined_at=row["quarantined_at"],
            restored_to=row["restored_to"],
            deleted_at=row["deleted_at"],
        )

    def list(self, *, status: str | None = None, limit: int = 200) -> list[QuarantinedFile]:
        query = "SELECT * FROM quarantine"
        params: list[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        with self.db.reader() as conn:
            rows = conn.execute(query, params).fetchall()
        return [item for item in (self._to_item(row) for row in rows) if item is not None]

    def update_status(self, item_id: int, status: str, **fields: Any) -> bool:
        allowed = {"restored_to", "deleted_at"}
        assignments = ["status = ?"]
        params: list[Any] = [status]
        for key, value in fields.items():
            if key not in allowed:
                raise ValueError(f"cannot update quarantine field {key}")
            assignments.append(f"{key} = ?")
            params.append(value)
        params.append(item_id)
        with self.db.session() as conn:
            cursor = conn.execute(f"UPDATE quarantine SET {', '.join(assignments)} WHERE id = ?", params)
            return cursor.rowcount > 0

    def total_bytes(self) -> int:
        with self.db.reader() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(size),0) FROM quarantine WHERE status = 'quarantined'"
            ).fetchone()
            return int(row[0] if row else 0)

    def counts(self) -> dict[str, int]:
        with self.db.reader() as conn:
            rows = conn.execute("SELECT status, COUNT(*) AS n FROM quarantine GROUP BY status").fetchall()
        out = {"quarantined": 0, "restored": 0, "deleted": 0, "missing": 0}
        for row in rows:
            out[row["status"]] = row["n"]
        return out


class SettingsRepository:
    """Validated policy overrides, persisted so restarts keep the operator's choice."""

    def __init__(self, db: Database):
        self.db = db

    def get_all(self) -> dict[str, str]:
        with self.db.reader() as conn:
            return {row["key"]: row["value"] for row in conn.execute("SELECT key, value FROM settings")}

    def set_many(self, values: dict[str, Any], actor: str) -> None:
        now = isoformat_z(utcnow())
        with self.db.session() as conn:
            for key, value in values.items():
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?,?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at,"
                    " updated_by = excluded.updated_by",
                    (key, str(value), now, actor),
                )


class AuditRepository:
    def __init__(self, db: Database):
        self.db = db

    def record(
        self,
        *,
        actor: str,
        action: str,
        target: str | None = None,
        outcome: str = "success",
        detail: dict[str, Any] | None = None,
        source_ip: str | None = None,
    ) -> int:
        with self.db.session() as conn:
            cursor = conn.execute(
                "INSERT INTO audit_log (ts, actor, action, target, outcome, detail, source_ip) VALUES (?,?,?,?,?,?,?)",
                (isoformat_z(utcnow()), actor, action, target, outcome, json_dumps(detail or {}), source_ip),
            )
            return int(cursor.lastrowid or 0)

    def list(
        self,
        *,
        limit: int = 200,
        action: str | None = None,
        actor: str | None = None,
        since: datetime | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM audit_log WHERE 1=1"
        params: list[Any] = []
        if action:
            query += " AND action = ?"
            params.append(action)
        if actor:
            query += " AND actor = ?"
            params.append(actor)
        if since:
            query += " AND ts >= ?"
            params.append(isoformat_z(since))
        query += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        with self.db.reader() as conn:
            rows = [dict(row) for row in conn.execute(query, params)]
        for row in rows:
            row["detail"] = json_loads(row.get("detail"), {})
        return rows

    def count(self) -> int:
        with self.db.reader() as conn:
            return conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]


class AdminRepository:
    def __init__(self, db: Database):
        self.db = db

    def get_by_username(self, username: str) -> dict[str, Any] | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT * FROM admins WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None

    def get(self, admin_id: int) -> dict[str, Any] | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT * FROM admins WHERE id = ?", (admin_id,)).fetchone()
        return dict(row) if row else None

    def count(self) -> int:
        with self.db.reader() as conn:
            return conn.execute("SELECT COUNT(*) FROM admins").fetchone()[0]

    def create(self, username: str, password_hash: str, *, must_change: bool = True) -> int:
        now = isoformat_z(utcnow())
        with self.db.session() as conn:
            cursor = conn.execute(
                "INSERT INTO admins (username, password_hash, created_at, updated_at, must_change_password)"
                " VALUES (?,?,?,?,?)",
                (username, password_hash, now, now, _bool(must_change)),
            )
            return int(cursor.lastrowid or 0)

    def update_password(self, username: str, password_hash: str, *, must_change: bool = False) -> bool:
        with self.db.session() as conn:
            cursor = conn.execute(
                "UPDATE admins SET password_hash = ?, updated_at = ?, must_change_password = ? WHERE username = ?",
                (password_hash, isoformat_z(utcnow()), _bool(must_change), username),
            )
            return cursor.rowcount > 0

    def record_login(self, username: str, *, success: bool, locked_until: str | None = None) -> None:
        now = isoformat_z(utcnow())
        with self.db.session() as conn:
            if success:
                conn.execute(
                    "UPDATE admins SET last_login_at = ?, failed_attempts = 0, locked_until = NULL WHERE username = ?",
                    (now, username),
                )
            else:
                conn.execute("UPDATE admins SET failed_attempts = failed_attempts + 1, locked_until = ? WHERE username = ?",
                             (locked_until, username))
