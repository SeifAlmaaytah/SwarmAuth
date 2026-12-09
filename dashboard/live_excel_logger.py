"""Non-blocking live Excel logging for the localhost dashboard.

The dashboard only enqueues already-received messages. All workbook work runs
on a separate PC thread and never contacts a drone or the serial port.
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from openpyxl import Workbook, load_workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
except ImportError:  # pragma: no cover - depends on the dashboard environment
    Workbook = None
    load_workbook = None


SENSOR_SHEET = "Sensor & PWM Data"
AUTH_SHEET = "Authentication Log"
PROTOCOL_SHEET = "Protocol Log"
SUMMARY_SHEET = "Summary"
PWM_MAX = 1023

SENSOR_HEADERS = [
    "Timestamp (Local)",
    "Timestamp ISO 8601",
    "Unix Time (ms)",
    "Data Label",
    "Drone",
    "Packet Counter",
    "Roll (deg)",
    "Pitch (deg)",
    "Yaw Rate (deg/s)",
    "Altitude (cm)",
    "Battery (mV)",
    "MPU Status",
    "ToF Status",
    "ToF Status Code",
    "PWM Output",
    "GPIO0 FL CCW (PWM)",
    "GPIO1 FR CW (PWM)",
    "GPIO3 RL CW (PWM)",
    "GPIO10 RR CCW (PWM)",
    "GPIO0 FL CCW (%)",
    "GPIO1 FR CW (%)",
    "GPIO3 RL CW (%)",
    "GPIO10 RR CCW (%)",
    "Authentication State",
    "Follower Authenticated",
    "Promoted Leader",
    "Last Reject",
    "Last Follower Command",
    "Leader Priority",
    "Raw JSON",
]

AUTH_HEADERS = [
    "Timestamp (Local)",
    "Timestamp ISO 8601",
    "Unix Time (ms)",
    "Data Label",
    "Node",
    "Drone / Peer",
    "Authentication Event",
    "Outcome",
    "Session ID",
    "Packet Counter",
    "Packet Type",
    "Reason",
    "Offender MAC",
    "Ground Authenticated",
    "Follower Authenticated",
    "Leader MAC",
    "Target MAC",
    "Raw JSON",
]

PROTOCOL_HEADERS = [
    "Timestamp (Local)",
    "Timestamp ISO 8601",
    "Unix Time (ms)",
    "Data Label",
    "Category",
    "Node",
    "Event",
    "Source Drone",
    "Target",
    "Role",
    "Wi-Fi Channel",
    "Session ID",
    "Counter",
    "Result",
    "Reason",
    "Packet Type",
    "Offender MAC",
    "Raw JSON",
    "Command Throttle (0-1000)",
    "Command Throttle (%)",
    "Command Roll (deg)",
    "Command Pitch (deg)",
    "Command Yaw (deg/s)",
    "Command Altitude (cm)",
    "Altitude Hold",
    "Armed",
    "Visual Hold",
]

AUTH_EVENT_NAMES = {
    "attack_blocked",
    "attack_report_reject",
    "auth_waiting_for_leader_hello",
    "authentication_requested",
    "ground_auth_reply_sent",
    "ground_hello_nudge_sent",
    "ground_session_active",
    "leader_election_deferred",
    "leader_failover_selected",
    "leader_selected",
    "primary_rejoin_deferred",
    "telemetry_reject",
    "waiting_for_leader_hello",
}


def _timestamp_parts(timestamp_ms: int) -> tuple[datetime, str, int]:
    aware = datetime.fromtimestamp(timestamp_ms / 1000.0).astimezone()
    return aware.replace(tzinfo=None), aware.isoformat(timespec="milliseconds"), timestamp_ms


def _json_text(message: dict[str, Any]) -> str:
    return json.dumps(message, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def _value(message: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = message.get(key)
        if value is not None:
            return value
    return None


def _bool_text(value: Any) -> str:
    if value is True:
        return "YES"
    if value is False:
        return "NO"
    return "N/A"


def _tof_text(message: dict[str, Any]) -> str:
    labels = {
        0: "RANGE OK",
        1: "SIGMA FAIL",
        2: "SIGNAL WEAK",
        3: "TOO CLOSE",
        4: "PHASE FAIL",
        5: "SENSOR FAULT",
        252: "HOLDING LAST RANGE",
        253: "STALE",
        254: "I2C FAULT",
        255: "WAITING",
    }
    status = message.get("tof_status")
    try:
        parsed = int(status)
    except (TypeError, ValueError):
        return "OK" if message.get("tof_ok") is True else "UNKNOWN"
    return labels.get(parsed, f"STATUS {parsed}")


def _protocol_category(event: str) -> str:
    event_lower = event.lower()
    if event == "telemetry":
        return "SENSORS / PWM"
    if "attack" in event_lower or "reject" in event_lower:
        return "SECURITY"
    if event in AUTH_EVENT_NAMES or "auth" in event_lower or "session" in event_lower:
        return "AUTHENTICATION"
    if "radio" in event_lower or event in {"boot", "peer_config", "packet_sizes"}:
        return "RADIO / PROTOCOL"
    if "command" in event_lower or event in {"armed_requested", "disarmed", "disarmed_all"}:
        return "FLIGHT CONTROL"
    return "PROTOCOL"


class LiveExcelLogger:
    """Batch dashboard records into an always-current .xlsx snapshot."""

    def __init__(self, path: Path, flush_interval_s: float = 1.0) -> None:
        self.path = path.resolve()
        self.flush_interval_s = max(0.25, flush_interval_s)
        self._queue: queue.Queue[tuple[str, dict[str, Any], int] | None] = queue.Queue()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._status = "starting"
        self._last_error = ""
        self._last_saved_ms = 0
        self._rows_written = 0
        self._enabled = Workbook is not None and load_workbook is not None
        self._thread: threading.Thread | None = None
        self._workbook = None
        self._ground_authenticated = False
        self._ground_session = ""
        self._auth_states: dict[str, Any] = {}
        # Rows are collected for one save interval, then inserted as one block
        # below the header. This keeps newest data at the top without doing an
        # expensive worksheet-wide row shift for every telemetry packet.
        self._pending_rows: dict[str, list[tuple[list[Any], int]]] = {
            SENSOR_SHEET: [],
            AUTH_SHEET: [],
            PROTOCOL_SHEET: [],
        }

        if not self._enabled:
            self._status = "disabled"
            self._last_error = "openpyxl is missing; install it with: python -m pip install openpyxl"
            return

        self._thread = threading.Thread(target=self._run, name="excel-live-logger", daemon=True)
        self._thread.start()

    @property
    def enabled(self) -> bool:
        return self._enabled

    def record_serial_message(self, message: dict[str, Any], timestamp_ms: int) -> None:
        if not self._enabled:
            return
        self._queue.put_nowait(("serial", dict(message), timestamp_ms))

    def record_dashboard_event(self, message: dict[str, Any], timestamp_ms: int | None = None) -> None:
        if not self._enabled:
            return
        self._queue.put_nowait(("dashboard", dict(message), timestamp_ms or int(time.time() * 1000)))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "status": self._status,
                "path": str(self.path),
                "queuedRecords": self._queue.qsize(),
                "rowsWritten": self._rows_written,
                "lastSavedMs": self._last_saved_ms,
                "lastError": self._last_error,
                "source": "dashboard only",
            }

    def stop(self) -> None:
        if not self._enabled or self._thread is None:
            return
        self._stop.set()
        self._queue.put_nowait(None)
        # A large historical workbook can take longer than a small smoke-test
        # file to insert the final batch and complete its atomic save.
        self._thread.join(timeout=30.0)

    def _run(self) -> None:
        try:
            self._workbook = self._load_or_create_workbook()
            with self._lock:
                self._status = "live"
            dirty = False
            next_save = time.monotonic() + self.flush_interval_s

            while True:
                timeout = max(0.05, next_save - time.monotonic())
                item = None
                try:
                    item = self._queue.get(timeout=timeout)
                except queue.Empty:
                    pass

                if item is not None:
                    kind, message, timestamp_ms = item
                    self._append_message(kind, message, timestamp_ms)
                    dirty = True

                stopping = self._stop.is_set()
                if stopping:
                    while True:
                        try:
                            pending = self._queue.get_nowait()
                        except queue.Empty:
                            break
                        if pending is None:
                            continue
                        kind, message, timestamp_ms = pending
                        self._append_message(kind, message, timestamp_ms)
                        dirty = True

                if dirty and (stopping or time.monotonic() >= next_save):
                    self._materialize_pending_rows()
                    self._refresh_summary()
                    if self._save_atomic():
                        dirty = False
                    next_save = time.monotonic() + self.flush_interval_s

                if stopping:
                    break
        except Exception as exc:  # pragma: no cover - defensive runtime guard
            with self._lock:
                self._status = "error"
                self._last_error = f"{type(exc).__name__}: {exc}"

    def _load_or_create_workbook(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            workbook = load_workbook(self.path)
        else:
            workbook = Workbook()
            workbook.active.title = SUMMARY_SHEET

        self._ensure_workbook_layout(workbook)
        return workbook

    def _ensure_workbook_layout(self, workbook) -> None:
        summary = workbook[SUMMARY_SHEET] if SUMMARY_SHEET in workbook.sheetnames else workbook.create_sheet(SUMMARY_SHEET, 0)
        sensor = workbook[SENSOR_SHEET] if SENSOR_SHEET in workbook.sheetnames else workbook.create_sheet(SENSOR_SHEET)
        auth = workbook[AUTH_SHEET] if AUTH_SHEET in workbook.sheetnames else workbook.create_sheet(AUTH_SHEET)
        protocol = workbook[PROTOCOL_SHEET] if PROTOCOL_SHEET in workbook.sheetnames else workbook.create_sheet(PROTOCOL_SHEET)

        self._ensure_data_sheet(sensor, SENSOR_HEADERS, [24, 31, 17, 18, 13, 16, 13, 13, 17, 14, 14, 13, 22, 17, 14, 21, 20, 20, 22, 20, 19, 19, 21, 28, 22, 18, 18, 23, 16, 70])
        self._ensure_data_sheet(auth, AUTH_HEADERS, [24, 31, 17, 27, 15, 19, 30, 20, 20, 16, 17, 24, 21, 22, 22, 21, 21, 70])
        self._ensure_data_sheet(protocol, PROTOCOL_HEADERS, [24, 31, 17, 22, 22, 15, 30, 17, 20, 14, 16, 20, 14, 15, 24, 18, 21, 70, 24, 21, 20, 21, 21, 23, 16, 13, 16])
        self._ensure_summary(summary)

    def _ensure_data_sheet(self, sheet, headers: list[str], widths: list[int]) -> None:
        if sheet.max_row == 1 and sheet.cell(1, 1).value is None:
            for index, header in enumerate(headers, start=1):
                sheet.cell(1, index, header)
        elif [sheet.cell(1, index + 1).value for index in range(len(headers))] != headers:
            for index, header in enumerate(headers, start=1):
                sheet.cell(1, index, header)

        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, sheet.max_row)}"
        sheet.sheet_view.showGridLines = False
        header_fill = PatternFill("solid", fgColor="17324D")
        header_font = Font(name="Aptos Display", size=10, bold=True, color="FFFFFF")
        header_border = Border(bottom=Side(style="medium", color="32B886"))
        for index, width in enumerate(widths, start=1):
            sheet.column_dimensions[get_column_letter(index)].width = width
            cell = sheet.cell(1, index)
            cell.fill = header_fill
            cell.font = header_font
            cell.border = header_border
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        sheet.row_dimensions[1].height = 34

    def _ensure_summary(self, sheet) -> None:
        sheet.sheet_view.showGridLines = False
        sheet.freeze_panes = "A10"
        sheet["A1"] = "SwarmAuth Live Drone Data"
        sheet["A2"] = "LIVE DASHBOARD LOGGER - dashboard data only; no direct drone communication"
        labels = [
            ("A4", "Logger Status"),
            ("A5", "Last Workbook Update"),
            ("A6", "Workbook Path"),
            ("D4", "Sensor / PWM Rows"),
            ("D5", "Authentication Rows"),
            ("D6", "Protocol Rows"),
        ]
        for cell, value in labels:
            sheet[cell] = value
        latest_headers = [
            "Drone",
            "Last Telemetry",
            "Link",
            "Authentication",
            "Roll (deg)",
            "Pitch (deg)",
            "Altitude (cm)",
            "MPU",
            "ToF",
            "GPIO0 PWM",
            "GPIO1 PWM",
            "GPIO3 PWM",
            "GPIO10 PWM",
            "Last Reject",
        ]
        for column, header in enumerate(latest_headers, start=1):
            sheet.cell(10, column, header)
        for row, drone in enumerate(("leader", "follower", "malicious"), start=11):
            sheet.cell(row, 1, drone.title())

        sheet.merge_cells("A1:N1") if "A1:N1" not in [str(rng) for rng in sheet.merged_cells.ranges] else None
        sheet.merge_cells("A2:N2") if "A2:N2" not in [str(rng) for rng in sheet.merged_cells.ranges] else None
        sheet["A1"].fill = PatternFill("solid", fgColor="102030")
        sheet["A1"].font = Font(name="Aptos Display", size=18, bold=True, color="FFFFFF")
        sheet["A1"].alignment = Alignment(vertical="center")
        sheet["A2"].fill = PatternFill("solid", fgColor="DDEFE8")
        sheet["A2"].font = Font(name="Aptos", size=10, color="17324D")
        sheet["A2"].alignment = Alignment(vertical="center")
        sheet.row_dimensions[1].height = 32
        sheet.row_dimensions[2].height = 24
        for cell in ("A4", "A5", "A6", "D4", "D5", "D6"):
            sheet[cell].font = Font(name="Aptos", size=10, bold=True, color="40566B")
        for cell in sheet[10]:
            if cell.column <= len(latest_headers):
                cell.fill = PatternFill("solid", fgColor="17324D")
                cell.font = Font(name="Aptos", size=10, bold=True, color="FFFFFF")
                cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        for index, width in enumerate([20, 32, 14, 26, 13, 13, 15, 12, 22, 14, 14, 14, 15, 20], start=1):
            sheet.column_dimensions[get_column_letter(index)].width = width
        sheet.row_dimensions[10].height = 32

    def _append_message(self, kind: str, message: dict[str, Any], timestamp_ms: int) -> None:
        message["_received_ms"] = timestamp_ms
        event = str(message.get("event", "message"))
        self._update_auth_context(event, message)
        self._append_protocol(kind, event, message, timestamp_ms)

        if event == "telemetry":
            self._append_sensor(message, timestamp_ms)
            self._append_telemetry_auth_transition(message, timestamp_ms)
        elif self._is_auth_event(event, message):
            self._append_auth(message, timestamp_ms)

    def _update_auth_context(self, event: str, message: dict[str, Any]) -> None:
        if event == "ground_session_active":
            self._ground_authenticated = True
            self._ground_session = str(message.get("session", ""))
        elif event in {"waiting_for_leader_hello", "auth_waiting_for_leader_hello"}:
            self._ground_authenticated = False
        elif event == "status" and isinstance(message.get("ground_authenticated"), bool):
            self._ground_authenticated = bool(message["ground_authenticated"])
            self._ground_session = str(message.get("ground_session", self._ground_session))

    def _append_sensor(self, message: dict[str, Any], timestamp_ms: int) -> None:
        source = str(message.get("from", message.get("node", "unknown"))).lower()
        motors = list(message.get("motors", [])) if isinstance(message.get("motors"), list) else []
        motors = (motors + [None, None, None, None])[:4]
        auth_value = message.get("follower_authenticated") if source == "leader" else message.get("authenticated")
        auth_label = (
            f"Ground session {'ACTIVE' if self._ground_authenticated else 'WAITING'}; "
            f"{'Follower' if source == 'leader' else source.title()} auth {_bool_text(auth_value)}"
        )
        local_dt, iso_text, unix_ms = _timestamp_parts(timestamp_ms)
        row = [
            local_dt,
            iso_text,
            unix_ms,
            "SENSOR & PWM",
            source,
            message.get("counter"),
            message.get("roll_deg"),
            message.get("pitch_deg"),
            message.get("yaw_rate_deg"),
            message.get("alt_cm"),
            message.get("battery_mv"),
            "OK" if message.get("mpu_ok") is True else "FAULT",
            _tof_text(message),
            message.get("tof_status"),
            "ENABLED" if message.get("motor_output_enabled") is True else "DISABLED",
            *motors,
            *[round(value * 100.0 / PWM_MAX, 1) if isinstance(value, (int, float)) else None for value in motors],
            auth_label,
            _bool_text(message.get("follower_authenticated")),
            _bool_text(message.get("promoted_leader")),
            message.get("last_reject"),
            message.get("last_follower_cmd"),
            message.get("leader_priority"),
            _json_text(message),
        ]
        self._append_row(self._workbook[SENSOR_SHEET], row, timestamp_column=1)
        self._update_latest_summary(source, row)

    def _append_telemetry_auth_transition(self, message: dict[str, Any], timestamp_ms: int) -> None:
        source = str(message.get("from", message.get("node", "unknown"))).lower()
        auth_value = message.get("follower_authenticated") if source == "leader" else message.get("authenticated")
        if auth_value is None:
            return
        state_key = f"telemetry:{source}"
        if self._auth_states.get(state_key) == auth_value:
            return
        self._auth_states[state_key] = auth_value
        transition = dict(message)
        transition["event"] = "telemetry_auth_state"
        transition["auth_outcome"] = "AUTHENTICATED" if auth_value else "NOT AUTHENTICATED"
        self._append_auth(transition, timestamp_ms)

    def _append_auth(self, message: dict[str, Any], timestamp_ms: int) -> None:
        local_dt, iso_text, unix_ms = _timestamp_parts(timestamp_ms)
        event = str(message.get("event", "authentication"))
        outcome = _value(message, "auth_outcome", "ok", "ground_authenticated", "authenticated", "follower_authenticated")
        if isinstance(outcome, bool):
            outcome = "SUCCESS / ACTIVE" if outcome else "FAILED / WAITING"
        elif outcome is None:
            outcome = "BLOCKED" if "attack" in event or "reject" in event else "IN PROGRESS"
        row = [
            local_dt,
            iso_text,
            unix_ms,
            "AUTHENTICATION / SECURITY",
            message.get("node"),
            _value(message, "from", "role", "target", "leader", "candidate", "offender"),
            event,
            str(outcome),
            _value(message, "session", "ground_session"),
            _value(message, "counter", "seen_counter", "cmd_counter_next"),
            message.get("packet"),
            message.get("reason"),
            message.get("offender"),
            _bool_text(message.get("ground_authenticated", self._ground_authenticated)),
            _bool_text(message.get("follower_authenticated")),
            _value(message, "leader", "active_leader", "configured_leader"),
            _value(message, "to", "target", "candidate"),
            _json_text(message),
        ]
        self._append_row(self._workbook[AUTH_SHEET], row, timestamp_column=1)

    def _append_protocol(self, kind: str, event: str, message: dict[str, Any], timestamp_ms: int) -> None:
        local_dt, iso_text, unix_ms = _timestamp_parts(timestamp_ms)
        result = _value(message, "ok", "status", "ground_authenticated", "authenticated")
        if isinstance(result, bool):
            result = "YES" if result else "NO"
        row = [
            local_dt,
            iso_text,
            unix_ms,
            "DASHBOARD EVENT" if kind == "dashboard" else "PROTOCOL MESSAGE",
            _protocol_category(event),
            message.get("node"),
            event,
            message.get("from"),
            _value(message, "target", "to", "leader", "candidate"),
            message.get("role"),
            _value(message, "actual_channel", "target_channel", "channel"),
            _value(message, "session", "ground_session"),
            _value(message, "counter", "seen_counter"),
            result,
            message.get("reason"),
            message.get("packet"),
            message.get("offender"),
            _json_text(message),
            message.get("throttle"),
            round(message["throttle"] / 10.0, 1) if isinstance(message.get("throttle"), (int, float)) else None,
            round(message["rollDeg10"] / 10.0, 1) if isinstance(message.get("rollDeg10"), (int, float)) else None,
            round(message["pitchDeg10"] / 10.0, 1) if isinstance(message.get("pitchDeg10"), (int, float)) else None,
            round(message["yawDeg10"] / 10.0, 1) if isinstance(message.get("yawDeg10"), (int, float)) else None,
            message.get("altitudeCm"),
            _bool_text(bool(message["altitudeHold"])) if "altitudeHold" in message else None,
            _bool_text(message.get("armed")) if "armed" in message else None,
            _bool_text(message.get("visionEnabled")) if "visionEnabled" in message else None,
        ]
        self._append_row(self._workbook[PROTOCOL_SHEET], row, timestamp_column=1)

    def _is_auth_event(self, event: str, message: dict[str, Any]) -> bool:
        lower = event.lower()
        return (
            event in AUTH_EVENT_NAMES
            or "auth" in lower
            or "session" in lower
            or "reject" in lower
            or "attack" in lower
            or "ground_authenticated" in message
        )

    def _append_row(self, sheet, values: list[Any], timestamp_column: int) -> None:
        self._pending_rows[sheet.title].append((values, timestamp_column))
        with self._lock:
            self._rows_written += 1

    def _materialize_pending_rows(self) -> None:
        for sheet_name, pending in self._pending_rows.items():
            if not pending:
                continue

            sheet = self._workbook[sheet_name]
            sheet.insert_rows(2, amount=len(pending))
            raw_json_column = next(
                (cell.column for cell in sheet[1] if cell.value == "Raw JSON"),
                len(pending[0][0]),
            )

            # Messages are received oldest-to-newest during the interval. Write
            # the batch in reverse so the most recently received record is row 2.
            for row_index, (values, timestamp_column) in enumerate(reversed(pending), start=2):
                for column, value in enumerate(values, start=1):
                    sheet.cell(row_index, column, value)
                sheet.cell(row_index, timestamp_column).number_format = "yyyy-mm-dd hh:mm:ss.000"
                sheet.cell(row_index, 2).number_format = "@"
                sheet.cell(row_index, 3).number_format = "0"
                for cell in sheet[row_index][: len(values)]:
                    cell.font = Font(name="Aptos", size=9, color="172B3A")
                    cell.alignment = Alignment(
                        vertical="top",
                        wrap_text=cell.column == raw_json_column,
                    )
                    cell.border = Border(bottom=Side(style="hair", color="D7E0E7"))

            sheet.auto_filter.ref = (
                f"A1:{get_column_letter(len(pending[0][0]))}{sheet.max_row}"
            )
            pending.clear()

    def _update_latest_summary(self, source: str, sensor_row: list[Any]) -> None:
        row_map = {"leader": 11, "follower": 12, "malicious": 13}
        row_index = row_map.get(source)
        if row_index is None:
            return
        sheet = self._workbook[SUMMARY_SHEET]
        latest = [
            source.title(),
            sensor_row[0],
            "TELEMETRY ACTIVE",
            sensor_row[23],
            sensor_row[6],
            sensor_row[7],
            sensor_row[9],
            sensor_row[11],
            sensor_row[12],
            sensor_row[15],
            sensor_row[16],
            sensor_row[17],
            sensor_row[18],
            sensor_row[26],
        ]
        for column, value in enumerate(latest, start=1):
            sheet.cell(row_index, column, value)
        sheet.cell(row_index, 2).number_format = "yyyy-mm-dd hh:mm:ss.000"

    def _refresh_summary(self) -> None:
        sheet = self._workbook[SUMMARY_SHEET]
        now = datetime.now()
        sheet["B4"] = "LIVE"
        sheet["B5"] = now
        sheet["B5"].number_format = "yyyy-mm-dd hh:mm:ss.000"
        sheet["B6"] = f"{self.path.name} (project root)"
        sheet["E4"] = max(0, self._workbook[SENSOR_SHEET].max_row - 1)
        sheet["E5"] = max(0, self._workbook[AUTH_SHEET].max_row - 1)
        sheet["E6"] = max(0, self._workbook[PROTOCOL_SHEET].max_row - 1)
        for cell in ("B4", "B5", "B6", "E4", "E5", "E6"):
            sheet[cell].font = Font(name="Aptos", size=10, bold=True, color="102030")

    def _save_atomic(self) -> bool:
        temporary_path = self.path.with_name(f".{self.path.stem}.pending.xlsx")
        try:
            self._workbook.save(temporary_path)
            os.replace(temporary_path, self.path)
        except OSError as exc:
            with self._lock:
                self._status = "waiting to save"
                self._last_error = (
                    f"{type(exc).__name__}: {exc}. Close the workbook in Excel so the live logger can update it."
                )
            return False

        with self._lock:
            self._status = "live"
            self._last_error = ""
            self._last_saved_ms = int(time.time() * 1000)
        return True
