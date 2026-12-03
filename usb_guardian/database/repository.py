"""Repository providing structured CRUD operations across all 9 USB Guardian tables."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from usb_guardian.database.database import DatabaseManager
from usb_guardian.database.models import (
    AuditLogRecord,
    BlockedDeviceRecord,
    DeviceEventRecord,
    DeviceRecord,
    PolicyRecord,
    QuarantinedFileRecord,
    ScanResultRecord,
    SecurityAlertRecord,
    TrustedDeviceRecord,
)
from usb_guardian.utils.helpers import utc_now_iso


class Repository:
    """Data-access layer keeping device identity, trust status, and file scans distinct."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    # ------------------------------------------------------------------
    # Devices
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_device(row: sqlite3.Row) -> DeviceRecord:
        return DeviceRecord(
            fingerprint=row["fingerprint"],
            vendor_id=row["vendor_id"],
            product_id=row["product_id"],
            manufacturer=row["manufacturer"],
            product=row["product"],
            serial=row["serial"],
            interface_classes=json.loads(row["interface_classes"] or "[]"),
            device_node=row["device_node"],
            bus_port=row["bus_port"],
            mount_point=row["mount_point"],
            capacity_bytes=row["capacity_bytes"],
            platform=row["platform"],
            source=row["source"],
            identity_confidence=row["identity_confidence"],
            has_complete_identity=bool(row["has_complete_identity"]),
            risk_level=row["risk_level"],
            risk_score=int(row["risk_score"]),
            risk_reasons=json.loads(row["risk_reasons"] or "[]"),
            connection_state=row["connection_state"],
            enforcement_mode=row["enforcement_mode"],
            enforced_at_os_level=bool(row["enforced_at_os_level"]),
            scan_status=row["scan_status"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
        )

    def upsert_device(self, device: DeviceRecord) -> DeviceRecord:
        now = utc_now_iso()
        first_seen = device.first_seen or now
        last_seen = device.last_seen or now

        with self.db.connection() as conn:
            existing = conn.execute(
                "SELECT first_seen, scan_status, connection_state FROM devices WHERE fingerprint = ?",
                (device.fingerprint,),
            ).fetchone()

            if existing:
                first_seen = existing["first_seen"]
                # Preserve scan_status ONLY while the device stays continuously connected;
                # if it was unplugged ('disconnected') and re-inserted, reset to 'not_scanned'
                # so its filesystem is scanned fresh upon reconnection!
                if (
                    existing["connection_state"] == "connected"
                    and device.scan_status == "not_scanned"
                    and existing["scan_status"] != "not_scanned"
                ):
                    device.scan_status = existing["scan_status"]

            conn.execute(
                """
                INSERT INTO devices (
                    fingerprint, vendor_id, product_id, manufacturer, product, serial,
                    interface_classes, device_node, bus_port, mount_point, capacity_bytes,
                    platform, source, identity_confidence, has_complete_identity,
                    risk_level, risk_score, risk_reasons, connection_state,
                    enforcement_mode, enforced_at_os_level, scan_status, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    vendor_id=excluded.vendor_id,
                    product_id=excluded.product_id,
                    manufacturer=CASE WHEN excluded.manufacturer != '' THEN excluded.manufacturer ELSE devices.manufacturer END,
                    product=CASE WHEN excluded.product != '' THEN excluded.product ELSE devices.product END,
                    serial=CASE WHEN excluded.serial != '' THEN excluded.serial ELSE devices.serial END,
                    interface_classes=excluded.interface_classes,
                    device_node=excluded.device_node,
                    bus_port=excluded.bus_port,
                    mount_point=CASE WHEN excluded.source = 'hardware' THEN excluded.mount_point WHEN excluded.mount_point != '' THEN excluded.mount_point ELSE devices.mount_point END,
                    capacity_bytes=COALESCE(excluded.capacity_bytes, devices.capacity_bytes),
                    platform=excluded.platform,
                    source=excluded.source,
                    identity_confidence=excluded.identity_confidence,
                    has_complete_identity=excluded.has_complete_identity,
                    risk_level=excluded.risk_level,
                    risk_score=excluded.risk_score,
                    risk_reasons=excluded.risk_reasons,
                    connection_state=excluded.connection_state,
                    enforcement_mode=excluded.enforcement_mode,
                    enforced_at_os_level=excluded.enforced_at_os_level,
                    scan_status=excluded.scan_status,
                    last_seen=excluded.last_seen
                """,
                (
                    device.fingerprint,
                    device.vendor_id,
                    device.product_id,
                    device.manufacturer,
                    device.product,
                    device.serial,
                    json.dumps(device.interface_classes),
                    device.device_node,
                    device.bus_port,
                    device.mount_point,
                    device.capacity_bytes,
                    device.platform,
                    device.source,
                    device.identity_confidence,
                    int(device.has_complete_identity),
                    device.risk_level,
                    device.risk_score,
                    json.dumps(device.risk_reasons),
                    device.connection_state,
                    device.enforcement_mode,
                    int(device.enforced_at_os_level),
                    device.scan_status,
                    first_seen,
                    last_seen,
                ),
            )
        device.first_seen = first_seen
        device.last_seen = last_seen
        return device

    def get_device(self, fingerprint: str) -> DeviceRecord | None:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
        return self._row_to_device(row) if row else None

    def list_devices(self, connection_state: str | None = None) -> list[DeviceRecord]:
        with self.db.connection() as conn:
            if connection_state:
                rows = conn.execute(
                    "SELECT * FROM devices WHERE connection_state = ? ORDER BY last_seen DESC",
                    (connection_state,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM devices ORDER BY connection_state ASC, last_seen DESC"
                ).fetchall()
        return [self._row_to_device(r) for r in rows]

    def find_devices_by_serial(self, serial: str) -> list[DeviceRecord]:
        if not serial:
            return []
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM devices WHERE serial = ?", (serial,)
            ).fetchall()
        return [self._row_to_device(r) for r in rows]

    def update_device_connection_state(
        self,
        fingerprint: str,
        connection_state: str,
        device_node: str | None = None,
        mount_point: str | None = None,
    ) -> None:
        now = utc_now_iso()
        with self.db.connection() as conn:
            if device_node is not None and mount_point is not None:
                conn.execute(
                    """
                    UPDATE devices
                    SET connection_state = ?, device_node = ?, mount_point = ?, last_seen = ?
                    WHERE fingerprint = ?
                    """,
                    (connection_state, device_node, mount_point, now, fingerprint),
                )
            else:
                conn.execute(
                    "UPDATE devices SET connection_state = ?, last_seen = ? WHERE fingerprint = ?",
                    (connection_state, now, fingerprint),
                )

    def update_device_enforcement(
        self, fingerprint: str, enforcement_mode: str, enforced_at_os_level: bool
    ) -> None:
        with self.db.connection() as conn:
            conn.execute(
                """
                UPDATE devices
                SET enforcement_mode = ?, enforced_at_os_level = ?, last_seen = ?
                WHERE fingerprint = ?
                """,
                (enforcement_mode, int(enforced_at_os_level), utc_now_iso(), fingerprint),
            )

    def update_device_scan_status(self, fingerprint: str, scan_status: str) -> None:
        with self.db.connection() as conn:
            conn.execute(
                "UPDATE devices SET scan_status = ?, last_seen = ? WHERE fingerprint = ?",
                (scan_status, utc_now_iso(), fingerprint),
            )

    # ------------------------------------------------------------------
    # Trusted Devices
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_trusted(row: sqlite3.Row) -> TrustedDeviceRecord:
        return TrustedDeviceRecord(
            id=row["id"],
            fingerprint=row["fingerprint"],
            label=row["label"],
            authorized_by=row["authorized_by"],
            authorization_type=row["authorization_type"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            notes=row["notes"],
            active=bool(row["active"]),
        )

    def upsert_trusted_device(self, record: TrustedDeviceRecord) -> TrustedDeviceRecord:
        created = record.created_at or utc_now_iso()
        with self.db.connection() as conn:
            # Remove active block if explicitly authorized
            conn.execute(
                "UPDATE blocked_devices SET active = 0 WHERE fingerprint = ?",
                (record.fingerprint,),
            )
            conn.execute(
                """
                INSERT INTO trusted_devices (
                    fingerprint, label, authorized_by, authorization_type,
                    created_at, expires_at, notes, active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    label=CASE WHEN excluded.label != '' THEN excluded.label ELSE trusted_devices.label END,
                    authorized_by=excluded.authorized_by,
                    authorization_type=excluded.authorization_type,
                    created_at=excluded.created_at,
                    expires_at=excluded.expires_at,
                    notes=excluded.notes,
                    active=excluded.active
                """,
                (
                    record.fingerprint,
                    record.label,
                    record.authorized_by,
                    record.authorization_type,
                    created,
                    record.expires_at,
                    record.notes,
                    int(record.active),
                ),
            )
            row = conn.execute(
                "SELECT * FROM trusted_devices WHERE fingerprint = ?",
                (record.fingerprint,),
            ).fetchone()
        return self._row_to_trusted(row)

    def get_trusted_device(
        self, fingerprint: str, active_only: bool = True
    ) -> TrustedDeviceRecord | None:
        query = "SELECT * FROM trusted_devices WHERE fingerprint = ?"
        if active_only:
            query += " AND active = 1"
        with self.db.connection() as conn:
            row = conn.execute(query, (fingerprint,)).fetchone()
        return self._row_to_trusted(row) if row else None

    def list_trusted_devices(self, active_only: bool = True) -> list[TrustedDeviceRecord]:
        query = "SELECT * FROM trusted_devices"
        if active_only:
            query += " WHERE active = 1"
        query += " ORDER BY created_at DESC"
        with self.db.connection() as conn:
            rows = conn.execute(query).fetchall()
        return [self._row_to_trusted(r) for r in rows]

    def deactivate_trusted_device(self, fingerprint: str) -> bool:
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE trusted_devices SET active = 0 WHERE fingerprint = ? AND active = 1",
                (fingerprint,),
            )
            return cur.rowcount > 0

    def set_trusted_device_type(
        self, fingerprint: str, authorization_type: str, notes: str | None = None
    ) -> None:
        with self.db.connection() as conn:
            if notes is not None:
                conn.execute(
                    "UPDATE trusted_devices SET authorization_type = ?, notes = ? WHERE fingerprint = ?",
                    (authorization_type, notes, fingerprint),
                )
            else:
                conn.execute(
                    "UPDATE trusted_devices SET authorization_type = ? WHERE fingerprint = ?",
                    (authorization_type, fingerprint),
                )

    # ------------------------------------------------------------------
    # Blocked Devices
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_blocked(row: sqlite3.Row) -> BlockedDeviceRecord:
        return BlockedDeviceRecord(
            id=row["id"],
            fingerprint=row["fingerprint"],
            reason=row["reason"],
            blocked_by=row["blocked_by"],
            severity=row["severity"],
            created_at=row["created_at"],
            active=bool(row["active"]),
        )

    def upsert_blocked_device(self, record: BlockedDeviceRecord) -> BlockedDeviceRecord:
        created = record.created_at or utc_now_iso()
        with self.db.connection() as conn:
            conn.execute(
                "UPDATE trusted_devices SET active = 0 WHERE fingerprint = ?",
                (record.fingerprint,),
            )
            conn.execute(
                """
                INSERT INTO blocked_devices (
                    fingerprint, reason, blocked_by, severity, created_at, active
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    reason=excluded.reason,
                    blocked_by=excluded.blocked_by,
                    severity=excluded.severity,
                    created_at=excluded.created_at,
                    active=excluded.active
                """,
                (
                    record.fingerprint,
                    record.reason,
                    record.blocked_by,
                    record.severity,
                    created,
                    int(record.active),
                ),
            )
            row = conn.execute(
                "SELECT * FROM blocked_devices WHERE fingerprint = ?",
                (record.fingerprint,),
            ).fetchone()
        return self._row_to_blocked(row)

    def get_blocked_device(
        self, fingerprint: str, active_only: bool = True
    ) -> BlockedDeviceRecord | None:
        query = "SELECT * FROM blocked_devices WHERE fingerprint = ?"
        if active_only:
            query += " AND active = 1"
        with self.db.connection() as conn:
            row = conn.execute(query, (fingerprint,)).fetchone()
        return self._row_to_blocked(row) if row else None

    def list_blocked_devices(self, active_only: bool = True) -> list[BlockedDeviceRecord]:
        query = "SELECT * FROM blocked_devices"
        if active_only:
            query += " WHERE active = 1"
        query += " ORDER BY created_at DESC"
        with self.db.connection() as conn:
            rows = conn.execute(query).fetchall()
        return [self._row_to_blocked(r) for r in rows]

    def deactivate_blocked_device(self, fingerprint: str) -> bool:
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE blocked_devices SET active = 0 WHERE fingerprint = ? AND active = 1",
                (fingerprint,),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Device Events
    # ------------------------------------------------------------------
    def add_device_event(self, event: DeviceEventRecord) -> DeviceEventRecord:
        ts = event.timestamp or utc_now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO device_events (
                    fingerprint, event_type, platform, device_node, decision_action,
                    enforcement_mode, enforced_at_os_level, latency_ms, details, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.fingerprint,
                    event.event_type,
                    event.platform,
                    event.device_node,
                    event.decision_action,
                    event.enforcement_mode,
                    int(event.enforced_at_os_level),
                    float(event.latency_ms),
                    event.details,
                    ts,
                ),
            )
            event.id = cur.lastrowid
            event.timestamp = ts
        return event

    def list_device_events(
        self, fingerprint: str | None = None, limit: int = 100
    ) -> list[DeviceEventRecord]:
        with self.db.connection() as conn:
            if fingerprint:
                rows = conn.execute(
                    "SELECT * FROM device_events WHERE fingerprint = ? ORDER BY id DESC LIMIT ?",
                    (fingerprint, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM device_events ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
        return [
            DeviceEventRecord(
                id=r["id"],
                fingerprint=r["fingerprint"],
                event_type=r["event_type"],
                platform=r["platform"],
                device_node=r["device_node"],
                decision_action=r["decision_action"],
                enforcement_mode=r["enforcement_mode"],
                enforced_at_os_level=bool(r["enforced_at_os_level"]),
                latency_ms=float(r["latency_ms"]),
                details=r["details"],
                timestamp=r["timestamp"],
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Security Alerts
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> SecurityAlertRecord:
        return SecurityAlertRecord(
            id=row["id"],
            fingerprint=row["fingerprint"],
            alert_type=row["alert_type"],
            severity=row["severity"],
            title=row["title"],
            description=row["description"],
            status=row["status"],
            created_at=row["created_at"],
            acknowledged_by=row["acknowledged_by"],
            resolved_at=row["resolved_at"],
        )

    def add_alert(self, alert: SecurityAlertRecord) -> SecurityAlertRecord:
        ts = alert.created_at or utc_now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO security_alerts (
                    fingerprint, alert_type, severity, title, description,
                    status, created_at, acknowledged_by, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.fingerprint,
                    alert.alert_type,
                    alert.severity,
                    alert.title,
                    alert.description,
                    alert.status,
                    ts,
                    alert.acknowledged_by,
                    alert.resolved_at,
                ),
            )
            alert.id = cur.lastrowid
            alert.created_at = ts
        return alert

    def get_alert(self, alert_id: int) -> SecurityAlertRecord | None:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM security_alerts WHERE id = ?", (alert_id,)
            ).fetchone()
        return self._row_to_alert(row) if row else None

    def list_alerts(
        self, status: str | None = None, severity: str | None = None, limit: int = 100
    ) -> list[SecurityAlertRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self.db.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM security_alerts {where_sql} ORDER BY id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def update_alert_status(
        self, alert_id: int, status: str, actor: str = "admin"
    ) -> SecurityAlertRecord | None:
        now = utc_now_iso()
        with self.db.connection() as conn:
            if status == "resolved":
                conn.execute(
                    """
                    UPDATE security_alerts
                    SET status = 'resolved', acknowledged_by = COALESCE(acknowledged_by, ?), resolved_at = ?
                    WHERE id = ?
                    """,
                    (actor, now, alert_id),
                )
            else:
                conn.execute(
                    "UPDATE security_alerts SET status = ?, acknowledged_by = ? WHERE id = ?",
                    (status, actor, alert_id),
                )
            row = conn.execute(
                "SELECT * FROM security_alerts WHERE id = ?", (alert_id,)
            ).fetchone()
        return self._row_to_alert(row) if row else None

    # ------------------------------------------------------------------
    # Scan Results
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_scan(row: sqlite3.Row) -> ScanResultRecord:
        return ScanResultRecord(
            id=row["id"],
            fingerprint=row["fingerprint"],
            target_path=row["target_path"],
            scanner_engine=row["scanner_engine"],
            status=row["status"],
            files_scanned=int(row["files_scanned"]),
            infected_count=int(row["infected_count"]),
            suspicious_count=int(row["suspicious_count"]),
            threats=json.loads(row["threats_json"] or "[]"),
            duration_ms=float(row["duration_ms"]),
            started_at=row["started_at"],
            completed_at=row["completed_at"],
        )

    def add_scan_result(self, scan: ScanResultRecord) -> ScanResultRecord:
        started = scan.started_at or utc_now_iso()
        completed = scan.completed_at or utc_now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_results (
                    fingerprint, target_path, scanner_engine, status,
                    files_scanned, infected_count, suspicious_count,
                    threats_json, duration_ms, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan.fingerprint,
                    scan.target_path,
                    scan.scanner_engine,
                    scan.status,
                    scan.files_scanned,
                    scan.infected_count,
                    scan.suspicious_count,
                    json.dumps(scan.threats),
                    float(scan.duration_ms),
                    started,
                    completed,
                ),
            )
            scan.id = cur.lastrowid
            scan.started_at = started
            scan.completed_at = completed
        return scan

    def list_scan_results(
        self, fingerprint: str | None = None, limit: int = 100
    ) -> list[ScanResultRecord]:
        with self.db.connection() as conn:
            if fingerprint:
                rows = conn.execute(
                    "SELECT * FROM scan_results WHERE fingerprint = ? ORDER BY id DESC LIMIT ?",
                    (fingerprint, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scan_results ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
        return [self._row_to_scan(r) for r in rows]

    # ------------------------------------------------------------------
    # Policies
    # ------------------------------------------------------------------
    def list_policies(self) -> list[PolicyRecord]:
        with self.db.connection() as conn:
            rows = conn.execute("SELECT * FROM policies ORDER BY key ASC").fetchall()
        return [
            PolicyRecord(
                key=r["key"],
                value=r["value"],
                value_type=r["value_type"],
                description=r["description"],
                updated_by=r["updated_by"],
                updated_at=r["updated_at"],
            )
            for r in rows
        ]

    def get_policy(self, key: str) -> PolicyRecord | None:
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM policies WHERE key = ?", (key,)).fetchone()
        if not row:
            return None
        return PolicyRecord(
            key=row["key"],
            value=row["value"],
            value_type=row["value_type"],
            description=row["description"],
            updated_by=row["updated_by"],
            updated_at=row["updated_at"],
        )

    def update_policy(self, key: str, value: str, updated_by: str = "admin") -> PolicyRecord | None:
        now = utc_now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE policies SET value = ?, updated_by = ?, updated_at = ? WHERE key = ?",
                (str(value), updated_by, now, key),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM policies WHERE key = ?", (key,)).fetchone()
        return PolicyRecord(
            key=row["key"],
            value=row["value"],
            value_type=row["value_type"],
            description=row["description"],
            updated_by=row["updated_by"],
            updated_at=row["updated_at"],
        )

    # ------------------------------------------------------------------
    # Audit Logs
    # ------------------------------------------------------------------
    def add_audit_log(self, entry: AuditLogRecord) -> AuditLogRecord:
        ts = entry.timestamp or utc_now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_logs (actor, action, target_fingerprint, details, ip_address, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.actor,
                    entry.action,
                    entry.target_fingerprint,
                    entry.details,
                    entry.ip_address,
                    ts,
                ),
            )
            entry.id = cur.lastrowid
            entry.timestamp = ts
        return entry

    def list_audit_logs(self, limit: int = 100) -> list[AuditLogRecord]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            AuditLogRecord(
                id=r["id"],
                actor=r["actor"],
                action=r["action"],
                target_fingerprint=r["target_fingerprint"],
                details=r["details"],
                ip_address=r["ip_address"],
                timestamp=r["timestamp"],
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Quarantined Files
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_quarantine(row: sqlite3.Row) -> QuarantinedFileRecord:
        return QuarantinedFileRecord(
            id=row["id"],
            fingerprint=row["fingerprint"],
            scan_id=row["scan_id"],
            original_path=row["original_path"],
            quarantine_path=row["quarantine_path"],
            sha256=row["sha256"],
            threat_name=row["threat_name"],
            file_size=int(row["file_size"]),
            status=row["status"],
            quarantined_at=row["quarantined_at"],
            restored_at=row["restored_at"],
        )

    def add_quarantined_file(self, record: QuarantinedFileRecord) -> QuarantinedFileRecord:
        ts = record.quarantined_at or utc_now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO quarantined_files (
                    fingerprint, scan_id, original_path, quarantine_path,
                    sha256, threat_name, file_size, status, quarantined_at, restored_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.fingerprint,
                    record.scan_id,
                    record.original_path,
                    record.quarantine_path,
                    record.sha256,
                    record.threat_name,
                    record.file_size,
                    record.status,
                    ts,
                    record.restored_at,
                ),
            )
            record.id = cur.lastrowid
            record.quarantined_at = ts
        return record

    def get_quarantined_file(self, record_id: int) -> QuarantinedFileRecord | None:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM quarantined_files WHERE id = ?", (record_id,)
            ).fetchone()
        return self._row_to_quarantine(row) if row else None

    def list_quarantined_files(self, status: str | None = None) -> list[QuarantinedFileRecord]:
        with self.db.connection() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM quarantined_files WHERE status = ? ORDER BY id DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM quarantined_files ORDER BY id DESC"
                ).fetchall()
        return [self._row_to_quarantine(r) for r in rows]

    def update_quarantined_file_status(self, record_id: int, status: str) -> None:
        restored = utc_now_iso() if status == "restored" else None
        with self.db.connection() as conn:
            conn.execute(
                "UPDATE quarantined_files SET status = ?, restored_at = COALESCE(?, restored_at) WHERE id = ?",
                (status, restored, record_id),
            )
