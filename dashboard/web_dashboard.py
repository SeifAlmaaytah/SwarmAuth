#!/usr/bin/env python3
"""Localhost web dashboard for the SwarmAuth ESP-NOW drone demo.

Run from the project root:

    python run.py

Optional manual serial port override:

    python run.py --port COM7

Pyserial is required for the ESP32 link and openpyxl maintains the live log:

    python -m pip install pyserial openpyxl
"""

from __future__ import annotations

import argparse
import json
import math
import mimetypes
import os
import queue
import socket
import sys
import threading
import time
import traceback
import webbrowser
from collections import deque
from dataclasses import asdict, dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

try:
    from .live_excel_logger import LiveExcelLogger
except ImportError:
    from live_excel_logger import LiveExcelLogger

try:
    import serial
    from serial.tools import list_ports
except ImportError:  # pragma: no cover - depends on user Python environment
    serial = None
    list_ports = None


ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"
LOG_PATH = ROOT.parent / "web_dashboard.err.log"
LIVE_EXCEL_PATH = ROOT.parent / "Drone_Live_Data.xlsx"
SERIAL_BAUD = 115200
COMMAND_PERIOD_S = 0.02
HEARTBEAT_TIMEOUT_S = 1.5
LINK_ACTIVE_MS = 1500
LINK_GAP_WARN_MS = 1000
SERIAL_WARNING_PERIOD_MS = 10000
SERIAL_NOISE_PERIOD_MS = 30000
PROTOCOL_NAME = "SwarmAuth over ESP-NOW"
COMMAND_RATE_HZ = 50
TELEMETRY_RATE_HZ = 10
FLIGHT_LOOP_HZ = 250
CONTROL_TARGETS = ("leader", "follower", "malicious")
CONTROL_TARGET_IDS = {name: index for index, name in enumerate(CONTROL_TARGETS)}
ATTACK_COMMANDS = {
    "replay",
    "attack badtag",
    "attack fakeauth",
    "attack burst",
    "attack stop",
}


def now_ms() -> int:
    return int(time.time() * 1000)


def safe_print(text: str) -> None:
    if sys.stdout is None:
        return
    try:
        print(text)
    except OSError:
        pass


def log_crash(exc: BaseException) -> None:
    try:
        LOG_PATH.write_text(
            f"{time.strftime('%Y-%m-%d %H:%M:%S')} startup/runtime error\n"
            f"{''.join(traceback.format_exception(type(exc), exc, exc.__traceback__))}",
            encoding="utf-8",
        )
    except OSError:
        pass


def log_lifecycle(text: str) -> None:
    try:
        with LOG_PATH.open("a", encoding="utf-8") as handle:
            handle.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}\n")
    except OSError:
        pass


def clamp_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, parsed))


def compact_dict(data: dict[str, Any]) -> str:
    ignored = {"node", "event", "commands", "_received_ms"}
    text = " ".join(f"{key}={value}" for key, value in data.items() if key not in ignored)
    return text[:160]


def tof_status_text(message: dict[str, Any]) -> str:
    labels = {
        1: "sigma fail",
        2: "signal weak",
        3: "too close",
        4: "phase fail",
        5: "sensor fault",
        252: "holding last range",
        253: "stale",
        254: "I2C fault",
        255: "waiting",
    }
    try:
        status = int(message.get("tof_status"))
    except (TypeError, ValueError):
        if message.get("tof_ok") is True:
            return "range OK"
        return "no valid range" if message.get("tof_ok") is False else "unknown"
    if status == 252:
        return labels[status]
    if message.get("tof_ok") is True:
        return "range OK"
    return labels.get(status, f"status {status}")


def yes_no(value: Any) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "n/a"


@dataclass
class BrowserCommandState:
    throttle: int = 0
    rollDeg10: int = 0
    pitchDeg10: int = 0
    yawDeg10: int = 0
    altitudeCm: int = 80
    altitudeHold: int = 0
    armed: bool = False
    visionEnabled: bool = False
    controlTarget: str = "leader"

    def serial_line(self) -> str:
        mode_val = 1 if self.altitudeHold else 0
        target_id = CONTROL_TARGET_IDS.get(self.controlTarget, 0)
        return (
            f"cmd {self.throttle} {self.rollDeg10} {self.pitchDeg10} "
            f"{self.yawDeg10} {self.altitudeCm} {mode_val} {target_id}"
        )


class EventHub:
    def __init__(self) -> None:
        self._clients: list[queue.Queue[str]] = []
        self._lock = threading.Lock()

    def subscribe(self) -> queue.Queue[str]:
        client: queue.Queue[str] = queue.Queue(maxsize=100)
        with self._lock:
            self._clients.append(client)
        return client

    def unsubscribe(self, client: queue.Queue[str]) -> None:
        with self._lock:
            if client in self._clients:
                self._clients.remove(client)

    def publish(self, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, separators=(",", ":"))
        with self._lock:
            clients = list(self._clients)
        for client in clients:
            try:
                client.put_nowait(encoded)
            except queue.Full:
                try:
                    client.get_nowait()
                    client.put_nowait(encoded)
                except queue.Empty:
                    pass


class DashboardState:
    def __init__(self, hub: EventHub, excel_logger: LiveExcelLogger | None = None) -> None:
        self.hub = hub
        self.excel_logger = excel_logger
        self._lock = threading.Lock()
        # Session evidence is intentionally unbounded: the demonstration log
        # must remain available from dashboard startup until the process exits.
        self.events: deque[dict[str, Any]] = deque()
        self.telemetry: dict[str, dict[str, Any]] = {}
        self.packet_sizes: dict[str, int] = {}
        self.telemetry_count = 0
        self.attack_count = 0
        self.serial_lines = 0
        self.raw_ignored_count = 0
        self.last_raw_preview = ""
        self.link_latency_ms: dict[str, int | None] = {
            "k_gl": None,
            "k_lf": None,
        }
        self.link_latency_total_ms: dict[str, int] = {
            "k_gl": 0,
            "k_lf": 0,
        }
        self.link_latency_sample_count: dict[str, int] = {
            "k_gl": 0,
            "k_lf": 0,
        }
        self.last_seen_ms = 0
        self.link_seen_ms: dict[str, int] = {}
        self.link_gap_ms: dict[str, int] = {}
        self.link_max_gap_ms: dict[str, int] = {}
        self.ground_session_active = False
        self.ground_session_id = ""
        self.swarm_session_active = False
        self.last_follower_auth_flag: bool | None = None
        self.protocol: dict[str, Any] = {
            "name": PROTOCOL_NAME,
            "transport": "ESP-NOW",
            "channel": "waiting",
            "targetChannel": None,
            "actualChannel": None,
            "groundLink": "Waiting for Leader HELLO",
            "swarmLink": "Waiting for K_LF telemetry",
            "attitudePid": "Always on when armed",
            "groundMac": "waiting",
            "configuredLeader": "waiting",
            "configuredFollower": "waiting",
            "configuredMalicious": "waiting",
            "activeLeader": "waiting",
            "activeLeaderRole": "leader",
            "leaderElection": "Primary leader",
            "backupLeaderActive": False,
            "groundSession": "waiting",
            "commandRateHz": COMMAND_RATE_HZ,
            "telemetryRateHz": TELEMETRY_RATE_HZ,
            "flightLoopHz": FLIGHT_LOOP_HZ,
            "ignoredSerialLines": 0,
            "lastRawPreview": "",
        }
        self._event_throttle_ms: dict[str, int] = {}
        self._telemetry_seen_once: set[str] = set()
        self.on_leadership_change: Callable[[bool], None] | None = None
        self.replay_demo_until_ms = 0

    def mark_attack_command(self, command: str) -> None:
        if command == "replay":
            with self._lock:
                self.replay_demo_until_ms = now_ms() + 4000

    def _notify_leadership_change(self, elected: bool) -> None:
        callback = self.on_leadership_change
        if callback is not None:
            callback(elected)

    def _reset_latency_average_locked(self, link: str) -> None:
        self.link_latency_ms[link] = None
        self.link_latency_total_ms[link] = 0
        self.link_latency_sample_count[link] = 0

    def _add_latency_sample_locked(self, link: str, sample_ms: int) -> int:
        self.link_latency_total_ms[link] += sample_ms
        self.link_latency_sample_count[link] += 1
        count = self.link_latency_sample_count[link]
        # Integer milliseconds with conventional half-up rounding. The first
        # sample is displayed unchanged; every later value is the cumulative
        # average of all valid samples received for that link.
        average_ms = (self.link_latency_total_ms[link] + count // 2) // count
        self.link_latency_ms[link] = average_ms
        return average_ms

    def add_event(
        self,
        text: str,
        level: str = "info",
        raw: dict[str, Any] | None = None,
        *,
        category: str = "system",
        key: str | None = None,
        suppress_ms: int = 0,
    ) -> None:
        ts = now_ms()
        if key is not None and suppress_ms > 0:
            with self._lock:
                last_ts = self._event_throttle_ms.get(key, 0)
                if ts - last_ts < suppress_ms:
                    return
                self._event_throttle_ms[key] = ts

        item = {"ts": ts, "text": text, "level": level, "category": category}
        if raw is not None:
            item["raw"] = raw
        with self._lock:
            self.events.appendleft(item)
        self.hub.publish({"type": "event", "event": item})

    def mark_auth_requested(self) -> None:
        if self.excel_logger is not None:
            self.excel_logger.record_dashboard_event(
                {
                    "node": "dashboard",
                    "event": "authentication_requested",
                    "target": "follower",
                    "protocol": PROTOCOL_NAME,
                }
            )
        self.add_event("Follower authentication requested (button A / REAUTH flag)", "info", category="control")

    def reset_links(self) -> None:
        with self._lock:
            self.link_seen_ms.clear()
            self.link_gap_ms.clear()
            self.link_max_gap_ms.clear()
            self.ground_session_active = False
            self.ground_session_id = ""
            self.swarm_session_active = False
            self.last_follower_auth_flag = None
            self._reset_latency_average_locked("k_gl")
            self._reset_latency_average_locked("k_lf")
            self.protocol["groundLink"] = "Disconnected"
            self.protocol["swarmLink"] = "Disconnected"
            self.protocol["groundSession"] = "none"

    def _links_locked(self) -> dict[str, dict[str, Any]]:
        now = now_ms()

        def build(role: str) -> dict[str, Any]:
            seen = self.link_seen_ms.get(role, 0)
            age = now - seen if seen else None
            active = age is not None and age <= LINK_ACTIVE_MS
            detail = "active" if active else "waiting"
            active_leader_role = str(self.protocol.get("activeLeaderRole", "leader"))
            if role == active_leader_role and self.ground_session_active:
                detail = "K_GL active" if active else "session stale"
                if role == "follower" and self.protocol.get("backupLeaderActive"):
                    detail = "elected leader; direct ground session" if active else "elected session stale"
            elif role == "follower" and active:
                detail = "K_LF active"
            if role == "malicious" and active:
                detail = "direct control key active"
            return {
                "active": active,
                "ageMs": age,
                "lastSeenMs": seen,
                "gapMs": self.link_gap_ms.get(role),
                "maxGapMs": self.link_max_gap_ms.get(role),
                "detail": detail,
                "session": self.ground_session_id if role == active_leader_role else "",
            }

        links = {role: build(role) for role in CONTROL_TARGETS}
        if self.protocol.get("backupLeaderActive"):
            physical_backup = dict(links["follower"])
            physical_backup.update(
                {
                    "detail": "Elected Leader; direct ground session",
                    "physicalRole": "follower",
                    "displayLabel": "Elected Leader",
                }
            )
            links["leader"] = physical_backup
            links["follower"] = {
                "active": False,
                "ageMs": None,
                "lastSeenMs": 0,
                "gapMs": None,
                "maxGapMs": None,
                "detail": "Unavailable while Elected Leader is active",
                "session": "",
                "physicalRole": None,
                "displayLabel": "Follower",
            }
        if self.ground_session_active:
            self.protocol["groundLink"] = (
                "Authenticated leader session active" if links["leader"].get("active")
                else "Leader session stale; waiting for telemetry"
            )
        if self.protocol.get("backupLeaderActive"):
            self.protocol["swarmLink"] = "No downstream Follower while Elected Leader is active"
        elif links["follower"]["active"]:
            self.protocol["swarmLink"] = "Leader-Follower K_LF active"
        elif self.swarm_session_active:
            self.protocol["swarmLink"] = "K_LF stale; waiting for Follower telemetry"
        return links

    def links_snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return self._links_locked()

    def protocol_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return dict(self.protocol)

    def publish_protocol(self) -> None:
        self.hub.publish({"type": "protocol", "protocol": self.protocol_snapshot()})

    def ingest_serial_line(self, line: str) -> None:
        line = "".join(ch for ch in line if ch == "\t" or ch == "\n" or ch == "\r" or ord(ch) >= 32)
        line = line.strip()
        if not line:
            return

        with self._lock:
            self.serial_lines += 1
            self.last_seen_ms = now_ms()

        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            preview = line[:120]
            with self._lock:
                self.raw_ignored_count += 1
                self.last_raw_preview = preview
                self.protocol["ignoredSerialLines"] = self.raw_ignored_count
                self.protocol["lastRawPreview"] = preview
            self.add_event(
                "Ignored non-JSON serial data. Check that the selected port is the ground bridge and baud is 115200.",
                "muted",
                {"preview": preview, "ignored": self.raw_ignored_count},
                category="diagnostic",
                key="serial_noise",
                suppress_ms=SERIAL_NOISE_PERIOD_MS,
            )
            self.publish_protocol()
            self.hub.publish({"type": "serial", "line": line})
            return

        received_ms = now_ms()
        msg["_received_ms"] = received_ms
        # This is a queue-only handoff. Workbook I/O runs on a separate PC
        # thread and cannot delay serial reception or generate drone traffic.
        if self.excel_logger is not None:
            self.excel_logger.record_serial_message(msg, received_ms)

        event = str(msg.get("event", "message"))
        node = str(msg.get("node", "?"))

        if event == "boot":
            target_channel = msg.get("target_channel")
            actual_channel = msg.get("actual_channel")
            mac = str(msg.get("mac", "unknown"))
            with self._lock:
                if target_channel is not None:
                    self.protocol["targetChannel"] = target_channel
                if actual_channel is not None:
                    self.protocol["actualChannel"] = actual_channel
                    self.protocol["channel"] = actual_channel
                if node == "ground":
                    self.protocol["groundMac"] = mac
                self.protocol["groundLink"] = "Radio ready; waiting for Leader HELLO"
            self.add_event(
                f"Radio boot: {node} MAC {mac} | ESP-NOW channel {actual_channel} (target {target_channel})",
                "info",
                msg,
                category="radio",
                key=f"boot:{node}:{mac}",
                suppress_ms=1500,
            )
            self.publish_protocol()
        elif event == "status":
            with self._lock:
                previous_elected = bool(self.protocol["backupLeaderActive"])
                self.protocol["groundMac"] = str(msg.get("ground_mac", self.protocol["groundMac"]))
                self.protocol["configuredLeader"] = str(
                    msg.get("configured_leader", self.protocol["configuredLeader"])
                )
                self.protocol["activeLeader"] = str(msg.get("active_leader", self.protocol["activeLeader"]))
                self.protocol["activeLeaderRole"] = str(
                    msg.get("active_leader_role", self.protocol["activeLeaderRole"])
                )
                self.protocol["backupLeaderActive"] = bool(
                    msg.get("leader_elected", self.protocol["backupLeaderActive"])
                )
                self.protocol["leaderElection"] = (
                    f"Elected Leader (priority {msg.get('leader_priority', 'n/a')})"
                    if self.protocol["backupLeaderActive"]
                    else "Primary leader"
                )
                self.protocol["groundSession"] = str(msg.get("ground_session", self.protocol["groundSession"]))
                self.ground_session_active = bool(msg.get("ground_authenticated", self.ground_session_active))
                self.protocol["groundLink"] = "K_GL active" if self.ground_session_active else "Waiting for K_GL"
                elected = bool(self.protocol["backupLeaderActive"])
            if elected != previous_elected:
                self._notify_leadership_change(elected)
            self.add_event(
                (
                    "Ground bridge status: "
                    f"K_GL={yes_no(msg.get('ground_authenticated'))} | "
                    f"telemetry ok={msg.get('telemetry_ok', 0)} | "
                    f"rejected={msg.get('telemetry_rejected', 0)}"
                ),
                "info",
                msg,
                category="status",
                key="ground_status",
                suppress_ms=3000,
            )
            self.publish_protocol()
        elif event == "peer_config":
            with self._lock:
                self.protocol["configuredLeader"] = str(msg.get("leader", self.protocol["configuredLeader"]))
                self.protocol["activeLeader"] = str(msg.get("active_leader", self.protocol["activeLeader"]))
                self.protocol["configuredFollower"] = str(
                    msg.get("follower", self.protocol["configuredFollower"])
                )
                self.protocol["configuredMalicious"] = str(
                    msg.get("malicious", self.protocol["configuredMalicious"])
                )
            self.add_event(
                (
                    "ESP-NOW peers configured: "
                    f"leader={msg.get('active_leader', msg.get('leader', 'unknown'))} | "
                    f"attacker={msg.get('malicious', 'unknown')} | "
                    f"leader peer={yes_no(msg.get('leader_peer_ok'))}"
                ),
                "info",
                msg,
                category="radio",
            )
            self.publish_protocol()
        elif event == "packet_sizes":
            with self._lock:
                self.packet_sizes = {
                    key: value for key, value in msg.items() if isinstance(value, int)
                }
                self.protocol["packetSizes"] = dict(self.packet_sizes)
            self.add_event(
                (
                    "Packet sizes ready: "
                    f"COMMAND={msg.get('command', 'n/a')} B | "
                    f"TELEMETRY={msg.get('telemetry', 'n/a')} B | "
                    "ESP-NOW limit=250 B"
                ),
                "info",
                msg,
                category="protocol",
            )
            self.publish_protocol()
        elif event == "telemetry":
            source = str(msg.get("from") or node).strip().lower()
            if source not in CONTROL_TARGETS:
                self.add_event(
                    f"Ignored telemetry from unknown source '{source or 'blank'}'",
                    "warn",
                    msg,
                    category="telemetry",
                    suppress_ms=5000,
                    key=f"telemetry_unknown_source_{source or 'blank'}",
                )
                return
            seen_ms = received_ms
            telemetry_first_seen = False
            follower_auth_transition: bool | None = None
            telemetry_gap_ms: int | None = None
            leadership_changed = False
            with self._lock:
                previous_seen_ms = self.link_seen_ms.get(source)
                if previous_seen_ms:
                    telemetry_gap_ms = max(0, seen_ms - previous_seen_ms)
                    self.link_gap_ms[source] = telemetry_gap_ms
                    self.link_max_gap_ms[source] = max(
                        telemetry_gap_ms,
                        self.link_max_gap_ms.get(source, 0),
                    )
                self.telemetry[source] = msg
                self.link_seen_ms[source] = seen_ms
                telemetry_first_seen = source not in self._telemetry_seen_once
                self._telemetry_seen_once.add(source)
                if source == "leader" and not self.swarm_session_active:
                    self.protocol["swarmLink"] = "Waiting for fresh Follower telemetry"
                if source == "leader" and isinstance(msg.get("follower_authenticated"), bool):
                    follower_auth = bool(msg["follower_authenticated"])
                    if follower_auth != self.last_follower_auth_flag:
                        follower_auth_transition = follower_auth
                        self.last_follower_auth_flag = follower_auth
                    if follower_auth:
                        self.protocol["swarmLink"] = "K_LF acknowledged; waiting for Follower telemetry"
                    else:
                        self.swarm_session_active = False
                        self._reset_latency_average_locked("k_lf")
                        self.protocol["swarmLink"] = "Waiting for Leader-Follower K_LF"
                if source == "follower":
                    if msg.get("promoted_leader") is True:
                        self._reset_latency_average_locked("k_lf")
                        leadership_changed = not bool(self.protocol["backupLeaderActive"])
                        self.protocol["activeLeaderRole"] = "follower"
                        self.protocol["backupLeaderActive"] = True
                        self.protocol["leaderElection"] = (
                            f"Elected Leader (priority {msg.get('leader_priority', 'n/a')})"
                        )
                        self.protocol["swarmLink"] = "No downstream Follower while Elected Leader is active"
                    else:
                        self.swarm_session_active = True
                        self.protocol["swarmLink"] = "Leader-Follower K_LF active"
                if self.ground_session_active:
                    self.protocol["groundLink"] = "K_GL active"
                k_gl_latency = msg.get("k_gl_latency_ms")
                if (
                    isinstance(k_gl_latency, int)
                    and not isinstance(k_gl_latency, bool)
                    and 0 <= k_gl_latency < 0xFFFF
                    and (source == "leader" or msg.get("promoted_leader") is True)
                ):
                    msg["k_gl_latency_ms"] = self._add_latency_sample_locked(
                        "k_gl", k_gl_latency
                    )
                k_lf_latency = msg.get("k_lf_latency_ms")
                if (
                    isinstance(k_lf_latency, int)
                    and not isinstance(k_lf_latency, bool)
                    and 0 <= k_lf_latency < 0xFFFF
                    and source == "leader"
                ):
                    msg["k_lf_latency_ms"] = self._add_latency_sample_locked(
                        "k_lf", k_lf_latency
                    )
                self.telemetry_count += 1
            if leadership_changed:
                self._notify_leadership_change(True)
            self.hub.publish({"type": "telemetry", "source": source, "message": msg})
            self.hub.publish({"type": "links", "links": self.links_snapshot()})
            self.publish_protocol()
            if telemetry_gap_ms is not None and telemetry_gap_ms >= LINK_GAP_WARN_MS:
                self.add_event(
                    f"{source.title()} telemetry gap {telemetry_gap_ms} ms",
                    "warn",
                    msg,
                    category="telemetry",
                    suppress_ms=5000,
                    key=f"telemetry_gap_{source}",
                )
            if follower_auth_transition is True:
                self.add_event(
                    "Swarm-Link active: Follower acknowledged the signed K_LF session",
                    "info",
                    msg,
                    category="protocol",
                    key="follower_auth_active",
                    suppress_ms=1000,
                )
            elif follower_auth_transition is False:
                self.add_event(
                    "Swarm-Link waiting: Leader does not have an acknowledged Follower session",
                    "warn",
                    msg,
                    category="protocol",
                    key="follower_auth_waiting",
                    suppress_ms=1000,
                )
            if telemetry_first_seen:
                if source == "malicious":
                    telemetry_summary = (
                        f"Malicious telemetry accepted: "
                        f"MPU={yes_no(msg.get('mpu_ok'))} | "
                        f"roll={msg.get('roll_deg', 'n/a')} deg | "
                        f"pitch={msg.get('pitch_deg', 'n/a')} deg | "
                        f"ToF={tof_status_text(msg)}"
                    )
                else:
                    telemetry_summary = (
                        f"{source.title()} telemetry accepted: "
                        f"MPU={yes_no(msg.get('mpu_ok'))} | "
                        f"ToF={tof_status_text(msg)} | "
                        f"PWM={yes_no(msg.get('motor_output_enabled'))}"
                    )
                self.add_event(
                    telemetry_summary,
                    "info",
                    msg,
                    category="telemetry",
                )
        elif event == "attack_blocked":
            reason = str(msg.get("reason", "unknown"))
            offender = str(msg.get("offender", "unknown")).upper()
            with self._lock:
                replay_demo_active = now_ms() <= self.replay_demo_until_ms
                trusted_macs = {
                    str(self.protocol.get("groundMac", "")).upper(),
                    str(self.protocol.get("configuredLeader", "")).upper(),
                    str(self.protocol.get("configuredFollower", "")).upper(),
                    str(self.protocol.get("activeLeader", "")).upper(),
                }
                trusted_stale = (
                    reason == "REPLAY_COUNTER"
                    and offender in trusted_macs
                    and not replay_demo_active
                )
                if not trusted_stale:
                    self.attack_count += 1
            if trusted_stale:
                self.add_event(
                    (
                        "Authenticated stale packet ignored: "
                        f"packet={msg.get('packet', 'packet')} | peer={msg.get('offender', 'unknown')}"
                    ),
                    "muted",
                    msg,
                    category="radio",
                    key=f"stale:{msg.get('packet')}:{msg.get('offender')}",
                    suppress_ms=3000,
                )
                return
            text = (
                f"Attack blocked: packet={msg.get('packet', 'packet')} | "
                f"reason={msg.get('reason', 'unknown')} | "
                f"offender={msg.get('offender', 'unknown')}"
            )
            self.add_event(
                text,
                "attack",
                msg,
                category="security",
                key=f"attack:{msg.get('packet')}:{msg.get('reason')}:{msg.get('offender')}",
                suppress_ms=250,
            )
        elif event in {
            "target_command_sent",
            "motor_test_sent",
            "armed_requested",
            "disarmed",
            "disarmed_all",
            "safe_landing_requested",
            "pc_link_lost_landing",
            "attack_tampered_hmac_sent",
            "attack_control_sent",
        }:
            if event == "target_command_sent":
                text = (
                    "Protected target command sent: "
                    f"target={msg.get('target', 'unknown')} | flags={msg.get('flags', 0)}"
                )
            elif event == "motor_test_sent":
                text = (
                    "Motor diagnostic command sent: "
                    f"motor={msg.get('motor', 'n/a')} | duty={msg.get('duty', 'n/a')} | "
                    f"duration={msg.get('duration', 'n/a')} ms"
                )
            elif event == "armed_requested":
                text = f"Arm requested for {msg.get('target', 'selected drone')}; throttle remains zero"
            elif event == "disarmed":
                text = f"Disarm sent to {msg.get('target', 'selected drone')}"
            elif event == "disarmed_all":
                text = "Emergency disarm sent to all three drones"
            elif event in {"safe_landing_requested", "pc_link_lost_landing"}:
                text = "PC command link stopped; onboard safe landing is active"
            elif event == "attack_tampered_hmac_sent":
                text = "Attack demo sent: tampered HMAC command toward Leader"
            else:
                text = (
                    "Attack board command sent: "
                    f"flags={msg.get('flags', 'n/a')} | target={msg.get('to', 'malicious board')}"
                )
            self.add_event(text, "info", msg, category="control", key=event, suppress_ms=500)
        elif event in {"serial_error", "telemetry_reject", "attack_report_reject"}:
            self.add_event(
                f"Warning: {event.replace('_', ' ')} | {compact_dict(msg)}",
                "warn",
                msg,
                category="diagnostic",
                key=event,
                suppress_ms=1500,
            )
        elif event in {
            "ground_auth_reply_sent",
            "ground_hello_nudge_sent",
            "ground_session_active",
            "ground_radio_probe",
            "auth_waiting_for_leader_hello",
            "waiting_for_leader_hello",
            "command_deferred",
            "leader_learned",
            "leader_selected",
            "leader_failover_selected",
            "leader_election_deferred",
            "primary_rejoin_deferred",
            "leader_beacon",
            "auth_unavailable",
            "attack_unavailable",
        }:
            publish_links = False
            leadership_transition: bool | None = None
            event_text = f"{node}: {event} {compact_dict(msg)}"
            event_key = event
            suppress_ms = 0
            with self._lock:
                if event in {"ground_session_active", "leader_beacon", "leader_learned"}:
                    observed_role = str(msg.get("role", "leader"))
                    self.link_seen_ms[observed_role] = now_ms()
                    publish_links = True
                if event == "ground_session_active":
                    active_role = str(msg.get("role", "leader"))
                    elected = bool(msg.get("elected", False))
                    previous_elected = bool(self.protocol["backupLeaderActive"])
                    next_ground_session_id = str(msg.get("session", ""))
                    if (
                        self.ground_session_id
                        and next_ground_session_id
                        and next_ground_session_id != self.ground_session_id
                    ):
                        self._reset_latency_average_locked("k_gl")
                        self._reset_latency_average_locked("k_lf")
                    self.ground_session_active = True
                    self.ground_session_id = next_ground_session_id
                    self.protocol["groundLink"] = "Authenticated leader session active"
                    self.protocol["groundSession"] = self.ground_session_id
                    self.protocol["activeLeader"] = str(msg.get("leader", self.protocol["activeLeader"]))
                    self.protocol["activeLeaderRole"] = active_role
                    self.protocol["backupLeaderActive"] = elected
                    self.protocol["leaderElection"] = (
                        f"Elected Leader (priority {msg.get('priority', 'n/a')})"
                        if elected
                        else "Primary leader"
                    )
                    if elected != previous_elected:
                        leadership_transition = elected
                    event_text = (
                        f"Ground-Link active: {'Elected Leader' if elected else 'Primary Leader'} SESSION verified "
                        f"(session {self.ground_session_id})"
                    )
                elif event == "ground_auth_reply_sent":
                    self.protocol["groundLink"] = "AUTH_REPLY sent; waiting for SESSION"
                    self.protocol["activeLeader"] = str(msg.get("leader", self.protocol["activeLeader"]))
                    event_text = (
                        "Ground-Link step 2: AUTH_REPLY sent to "
                        f"{str(msg.get('role', 'leader')).title()} after signed HELLO"
                    )
                elif event == "ground_hello_nudge_sent":
                    self.protocol["groundLink"] = "Ground nudge sent; waiting for signed Leader HELLO"
                    self.protocol["activeLeader"] = str(msg.get("to", self.protocol["activeLeader"]))
                    event_text = (
                        "Ground-Link recovery: signed ground nudge sent to Leader "
                        f"{self.protocol['activeLeader']}"
                    )
                    suppress_ms = 2500
                elif event == "ground_radio_probe":
                    target_channel = msg.get("target_channel")
                    actual_channel = msg.get("actual_channel")
                    if target_channel is not None:
                        self.protocol["targetChannel"] = target_channel
                    if actual_channel is not None:
                        self.protocol["actualChannel"] = actual_channel
                        self.protocol["channel"] = actual_channel
                    event_text = (
                        "Ground radio: "
                        f"RX={msg.get('rx_frames', 0)} | "
                        f"queue drops={msg.get('rx_queue_drops', 0)} | "
                        f"Leader TX ok={msg.get('leader_tx_success', 0)} | "
                        f"fail={msg.get('leader_tx_failure', 0)} | "
                        f"channel={actual_channel if actual_channel is not None else '?'}"
                    )
                    suppress_ms = 1000
                elif event in {"waiting_for_leader_hello", "auth_waiting_for_leader_hello"}:
                    self.protocol["groundLink"] = "Waiting for signed Leader HELLO"
                    event_text = "Ground-Link step 1: waiting for signed Leader HELLO"
                    suppress_ms = 3000
                elif event == "command_deferred":
                    event_text = (
                        "Command held: Ground-Link session is not active yet, so no flight command was sent"
                    )
                    suppress_ms = 2500
                elif event == "leader_learned":
                    self.protocol["activeLeader"] = str(msg.get("leader", self.protocol["activeLeader"]))
                    event_text = (
                        f"Signed Leader learned: {self.protocol['activeLeader']} "
                        f"({msg.get('reason', 'verified packet')})"
                    )
                elif event == "leader_selected":
                    active_role = str(msg.get("role", "leader"))
                    elected = bool(msg.get("elected", False))
                    previous_elected = bool(self.protocol["backupLeaderActive"])
                    self.protocol["activeLeader"] = str(msg.get("leader", self.protocol["activeLeader"]))
                    self.protocol["activeLeaderRole"] = active_role
                    self.protocol["backupLeaderActive"] = elected
                    self.protocol["leaderElection"] = (
                        f"Elected Leader (priority {msg.get('priority', 'n/a')})"
                        if elected
                        else "Primary leader"
                    )
                    if elected != previous_elected:
                        leadership_transition = elected
                    event_text = (
                        f"Leadership selected: {'Elected Leader' if elected else 'Primary Leader'} "
                        f"{self.protocol['activeLeader']} | "
                        f"priority={msg.get('priority', 'n/a')} | reason={msg.get('reason', 'verified')}"
                    )
                elif event == "leader_failover_selected":
                    active_role = str(msg.get("role", "follower"))
                    previous_elected = bool(self.protocol["backupLeaderActive"])
                    self.protocol["activeLeader"] = str(msg.get("leader", self.protocol["activeLeader"]))
                    self.protocol["activeLeaderRole"] = active_role
                    self.protocol["backupLeaderActive"] = True
                    self.protocol["leaderElection"] = (
                        f"Elected Leader (priority {msg.get('priority', 'n/a')})"
                    )
                    event_text = (
                        f"Leader failover: Elected Leader {self.protocol['activeLeader']} won the authenticated election"
                    )
                    if not previous_elected:
                        leadership_transition = True
                    publish_links = True
                elif event == "leader_election_deferred":
                    event_text = (
                        f"Election deferred for {msg.get('candidate', 'candidate')}: primary leader lease is still active"
                    )
                    suppress_ms = 2000
                elif event == "primary_rejoin_deferred":
                    event_text = "Primary leader rejoin was deferred by older firmware"
                    suppress_ms = 5000
                elif event == "leader_beacon":
                    self.protocol["activeLeader"] = str(msg.get("leader", self.protocol["activeLeader"]))
                    event_text = (
                        f"Leader beacon verified: {self.protocol['activeLeader']} | "
                        f"uptime={msg.get('uptime_ms', 'n/a')} ms"
                    )
                    suppress_ms = 5000
                elif event == "auth_unavailable":
                    event_text = "Follower authentication unavailable: Elected Leader has no downstream Follower"
                    suppress_ms = 2500
                elif event == "attack_unavailable":
                    event_text = "Replay demonstration unavailable: no downstream Follower is connected"
                    suppress_ms = 2500
            if leadership_transition is not None:
                self._notify_leadership_change(leadership_transition)
            self.add_event(
                event_text,
                "info",
                msg,
                category="protocol",
                key=event_key,
                suppress_ms=suppress_ms,
            )
            if publish_links:
                self.hub.publish({"type": "links", "links": self.links_snapshot()})
            self.publish_protocol()
        elif "reject" in event or "failed" in event:
            self.add_event(
                f"Warning: {event.replace('_', ' ')} | {compact_dict(msg)}",
                "warn",
                msg,
                category="diagnostic",
                key=event,
                suppress_ms=1500,
            )
        # Telemetry, attacks, and status are published above when needed.
        return

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "events": list(self.events),
                "telemetry": dict(self.telemetry),
                "packetSizes": dict(self.packet_sizes),
                "telemetryCount": self.telemetry_count,
                "attackCount": self.attack_count,
                "serialLines": self.serial_lines,
                "ignoredSerialLines": self.raw_ignored_count,
                "lastRawPreview": self.last_raw_preview,
                "kGlLatencyMs": self.link_latency_ms["k_gl"],
                "kLfLatencyMs": self.link_latency_ms["k_lf"],
                "lastSeenMs": self.last_seen_ms,
                "links": self._links_locked(),
                "protocol": dict(self.protocol),
            }


class SerialManager:
    def __init__(
        self,
        dashboard: DashboardState,
        hub: EventHub,
        preferred_port: str | None,
        baud: int,
    ) -> None:
        self.dashboard = dashboard
        self.hub = hub
        self.preferred_port = preferred_port
        self.baud = baud
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._serial = None
        self._port: str | None = None
        self._status = "pyserial missing" if serial is None else "searching"
        self._last_error = "" if serial is not None else "Install pyserial with: python -m pip install pyserial"
        self._manual_disconnect = False
        self._pending_motion: dict[str, str] = {}
        self._pending_motion_order: deque[str] = deque()
        self._pending_control: deque[str] = deque(maxlen=16)
        self._pending_auth = False
        self._pending_other: deque[str] = deque(maxlen=8)
        self._last_motion_write = 0.0
        self._thread = threading.Thread(target=self._run, name="serial-manager", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.disconnect(manual=True)

    def ports(self) -> list[dict[str, str]]:
        if list_ports is None:
            return []
        result = []
        for port in list_ports.comports():
            result.append(
                {
                    "device": port.device,
                    "description": port.description or "",
                    "manufacturer": port.manufacturer or "",
                    "hwid": port.hwid or "",
                }
            )
        return result

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "connected": self._serial is not None,
                "port": self._port,
                "status": self._status,
                "lastError": self._last_error,
                "preferredPort": self.preferred_port,
                "ports": self.ports(),
            }

    def set_preferred_port(self, port: str | None) -> None:
        with self._lock:
            self.preferred_port = port
            self._manual_disconnect = False
        self.disconnect(manual=False)

    def disconnect(self, manual: bool) -> None:
        with self._lock:
            if manual:
                self._manual_disconnect = True
            ser = self._serial
            self._serial = None
            self._port = None
            self._status = "disconnected" if manual else "searching"
            self._pending_motion.clear()
            self._pending_motion_order.clear()
            self._pending_control.clear()
            self._pending_auth = False
            self._pending_other.clear()
        if ser is not None:
            try:
                ser.close()
            except Exception:
                pass
        self.dashboard.reset_links()
        self.hub.publish({"type": "status", "serial": self.snapshot()})
        self.hub.publish({"type": "links", "links": self.dashboard.links_snapshot()})

    def write_line(self, line: str) -> bool:
        line = line.strip()
        if not line:
            return False
        with self._lock:
            ser = self._serial
            if ser is not None:
                if line.startswith("cmd "):
                    # Coalesce each target independently so multi-marker visual
                    # updates cannot erase another drone's latest state.
                    parts = line.split()
                    target = parts[7] if len(parts) >= 8 else "0"
                    if target not in self._pending_motion:
                        self._pending_motion_order.append(target)
                    self._pending_motion[target] = line
                elif line.startswith("arm") or line.startswith("disarm"):
                    if line == "disarm all":
                        self._pending_control.clear()
                    else:
                        parts = line.split()
                        target = parts[1] if len(parts) > 1 else "active"
                        self._pending_control = deque(
                            (
                                pending
                                for pending in self._pending_control
                                if not (
                                    (pending.startswith("arm") or pending.startswith("disarm"))
                                    and (pending.split()[1] if len(pending.split()) > 1 else "active") == target
                                )
                            ),
                            maxlen=16,
                        )
                    self._pending_control.append(line)
                elif line == "auth":
                    self._pending_auth = True
                elif len(self._pending_other) < self._pending_other.maxlen:
                    self._pending_other.append(line)
        if ser is None:
            self.dashboard.add_event(
                "Ground bridge is not connected yet. Flight commands are not being sent.",
                "warn",
                {"dropped": line},
                category="serial",
                key="serial_not_connected",
                suppress_ms=SERIAL_WARNING_PERIOD_MS,
            )
            return False
        return True

    def _flush_next_write(self, ser: Any) -> bool:
        now = time.monotonic()
        with self._lock:
            if self._pending_auth:
                line = "auth"
                self._pending_auth = False
            elif self._pending_control:
                line = self._pending_control.popleft()
            elif self._pending_other:
                line = self._pending_other.popleft()
            elif self._pending_motion_order and now - self._last_motion_write >= COMMAND_PERIOD_S:
                target = self._pending_motion_order.popleft()
                line = self._pending_motion.pop(target, None)
                if line is None:
                    return True
                self._last_motion_write = now
            else:
                return True
        try:
            ser.write((line + "\n").encode("utf-8"))
            self.hub.publish({"type": "tx", "line": line})
            return True
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)
            self.dashboard.add_event(f"Serial write failed: {exc}", "warn")
            self.disconnect(manual=False)
            return False

    def _run(self) -> None:
        if serial is None:
            return
        while not self._stop.is_set():
            with self._lock:
                manual_disconnect = self._manual_disconnect
            if manual_disconnect:
                time.sleep(0.5)
                continue

            if self._connect_once():
                self._read_loop()
            else:
                self.hub.publish({"type": "status", "serial": self.snapshot()})
                time.sleep(1.0)

    def _candidate_ports(self) -> list[str]:
        ports = self.ports()
        preferred = self.preferred_port
        ordered: list[str] = []
        if preferred:
            ordered.append(preferred)

        def score(port: dict[str, str]) -> int:
            text = " ".join(
                [
                    port.get("device", ""),
                    port.get("description", ""),
                    port.get("manufacturer", ""),
                    port.get("hwid", ""),
                ]
            ).lower()
            hints = ["esp32", "espressif", "cp210", "ch340", "wch", "usb serial", "uart", "jtag"]
            return sum(1 for hint in hints if hint in text)

        for port in sorted(ports, key=score, reverse=True):
            device = port["device"]
            if device not in ordered:
                ordered.append(device)
        return ordered

    def _connect_once(self) -> bool:
        candidates = self._candidate_ports()
        if not candidates:
            with self._lock:
                self._status = "waiting for serial port"
                self._last_error = ""
            return False

        for device in candidates:
            if self._stop.is_set():
                return False
            try:
                ser = serial.Serial(device, self.baud, timeout=0.01, write_timeout=0.05)
            except Exception as exc:
                with self._lock:
                    self._last_error = f"{device}: {exc}"
                continue

            if self._probe_ground_bridge(ser, device):
                with self._lock:
                    self._serial = ser
                    self._port = device
                    self._status = "connected"
                    self._last_error = ""
                self.dashboard.add_event(f"Ground bridge connected on {device}", "info")
                self.hub.publish({"type": "status", "serial": self.snapshot()})
                self.dashboard.mark_auth_requested()
                self.write_line("auth")
                self.write_line("disarm all")
                return True

            try:
                ser.close()
            except Exception:
                pass

        with self._lock:
            self._status = "ground bridge not found"
        return False

    def _probe_ground_bridge(self, ser: Any, device: str) -> bool:
        deadline = time.monotonic() + 2.8
        try:
            time.sleep(0.3)
            ser.write(b"status\n")
            ser.write(b"auth\n")
        except Exception as exc:
            with self._lock:
                self._last_error = f"{device}: probe failed: {exc}"
            return False

        while time.monotonic() < deadline:
            try:
                raw = ser.readline()
            except Exception as exc:
                with self._lock:
                    self._last_error = f"{device}: read failed: {exc}"
                return False
            if not raw:
                continue
            line = raw.decode("utf-8", errors="replace").strip()
            self.dashboard.ingest_serial_line(line)
            if '"node":"ground"' in line or '"node":"radio"' in line:
                return True
            if "ground" in line.lower() and "event" in line.lower():
                return True

        return False

    def _read_loop(self) -> None:
        read_buffer = b""
        while not self._stop.is_set():
            with self._lock:
                ser = self._serial
            if ser is None:
                return
            if not self._flush_next_write(ser):
                return
            try:
                raw = ser.read(max(1, ser.in_waiting))
            except Exception as exc:
                with self._lock:
                    self._last_error = str(exc)
                self.dashboard.add_event(f"Serial disconnected: {exc}", "warn")
                self.disconnect(manual=False)
                return
            if raw:
                read_buffer += raw
                while b"\n" in read_buffer:
                    line_bytes, read_buffer = read_buffer.split(b"\n", 1)
                    self.dashboard.ingest_serial_line(line_bytes.decode("utf-8", errors="replace"))


class DemoSerialManager:
    """Hardware-free 4-node simulator for interactive dashboard demonstrations."""

    def __init__(self, dashboard: DashboardState, hub: EventHub) -> None:
        self.dashboard = dashboard
        self.hub = hub
        self._lock = threading.Lock()
        self._connected = True
        self._stop = threading.Event()
        self._counter = 1
        self._burst_active = False
        self._armed = {"leader": False, "follower": False}
        self._targets = {
            "leader": {"thr": 0, "roll": 0.0, "pitch": 0.0, "yaw": 0.0, "alt": 80},
            "follower": {"thr": 0, "roll": 0.0, "pitch": 0.0, "yaw": 0.0, "alt": 80},
        }
        self._last_reject = {"leader": "NONE", "follower": "NONE", "malicious": "NONE"}
        self._thread = threading.Thread(target=self._run, name="demo-simulator", daemon=True)
        self._thread.start()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "connected": self._connected,
                "port": "DEMO",
                "status": "connected" if self._connected else "disconnected",
                "lastError": None,
                "preferredPort": "DEMO",
                "ports": [{"device": "DEMO", "description": "SwarmAuth 4-Node Hardware Simulator"}],
            }

    def set_preferred_port(self, port: str | None) -> None:
        with self._lock:
            self._connected = True
        self._emit_handshake()
        self.hub.publish({"type": "status", "serial": self.snapshot()})

    def disconnect(self, manual: bool) -> None:
        with self._lock:
            self._connected = False
            self._burst_active = False
            self._armed = {"leader": False, "follower": False}
        self.dashboard.reset_links()
        self.hub.publish({"type": "status", "serial": self.snapshot()})
        self.hub.publish({"type": "links", "links": self.dashboard.links_snapshot()})

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=1.0)

    def _emit(self, payload: dict[str, Any]) -> None:
        self.dashboard.ingest_serial_line(json.dumps(payload, separators=(",", ":")))

    def _emit_handshake(self) -> None:
        self._emit({
            "node": "ground",
            "event": "boot",
            "mac": "02:00:00:00:00:01",
            "target_channel": 6,
            "actual_channel": 6,
        })
        self._emit({
            "event": "packet_sizes",
            "hello": 50,
            "auth_reply": 66,
            "session": 66,
            "command": 50,
            "telemetry": 66,
            "reject": 46,
            "beacon": 60,
        })
        self._emit({
            "node": "ground",
            "event": "ground_auth_reply_sent",
            "leader": "02:00:00:00:00:02",
            "ok": True,
            "role": "leader",
        })
        self._emit({
            "node": "ground",
            "event": "ground_session_active",
            "leader": "02:00:00:00:00:02",
            "session": "0x454A8A81",
            "role": "leader",
            "rtt_ms": 14,
        })
        self._emit({
            "node": "ground",
            "event": "leader_beacon",
            "leader": "02:00:00:00:00:02",
            "uptime_ms": 4200,
        })

    def write_line(self, line: str) -> bool:
        cmd = line.strip()
        if not cmd:
            return False
        with self._lock:
            if not self._connected:
                return False
            if cmd == "auth":
                self._emit_handshake()
                return True
            if cmd.startswith("arm "):
                idx = cmd.split()[-1]
                name = "follower" if idx == "1" else "leader"
                self._armed[name] = True
                self._emit({"node": "ground", "event": "armed_requested", "target": name})
                return True
            if cmd.startswith("disarm "):
                arg = cmd.split()[-1]
                if arg == "all":
                    self._armed = {"leader": False, "follower": False}
                    self._emit({"node": "ground", "event": "disarmed_all"})
                else:
                    name = "follower" if arg == "1" else "leader"
                    self._armed[name] = False
                    self._emit({"node": "ground", "event": "disarmed", "target": name})
                return True
            if cmd == "land all":
                self._armed = {"leader": False, "follower": False}
                for t in self._targets.values():
                    t["thr"] = 0
                return True
            if cmd.startswith("c "):
                parts = cmd.split()
                if len(parts) >= 8:
                    target_id = int(parts[1])
                    name = "follower" if target_id == 1 else "leader"
                    if name in self._targets:
                        self._targets[name] = {
                            "thr": int(parts[2]),
                            "roll": int(parts[3]) / 10.0,
                            "pitch": int(parts[4]) / 10.0,
                            "yaw": int(parts[5]) / 10.0,
                            "alt": int(parts[6]),
                        }
                return True
            if cmd == "replay":
                self._last_reject["follower"] = "REPLAY_COUNTER"
                self._emit({
                    "node": "ground",
                    "event": "attack_blocked",
                    "packet": "COMMAND",
                    "reason": "REPLAY",
                    "offender": "02:00:00:00:00:04",
                })
                return True
            if cmd == "attack badtag":
                self._last_reject["malicious"] = "BAD_HMAC_TAG"
                self._emit({
                    "node": "ground",
                    "event": "attack_blocked",
                    "packet": "COMMAND",
                    "reason": "BAD_TAG",
                    "offender": "02:00:00:00:00:04",
                })
                return True
            if cmd == "attack fakeauth":
                self._last_reject["malicious"] = "UNKNOWN_PEER"
                self._emit({
                    "node": "ground",
                    "event": "attack_blocked",
                    "packet": "HELLO",
                    "reason": "UNKNOWN_PEER",
                    "offender": "02:00:00:00:00:04",
                })
                return True
            if cmd == "attack burst":
                self._burst_active = True
                return True
            if cmd == "attack stop":
                self._burst_active = False
                return True
        return True

    def _run(self) -> None:
        self._emit_handshake()
        t0 = time.monotonic()
        while not self._stop.wait(0.1):
            with self._lock:
                if not self._connected:
                    continue
                elapsed = time.monotonic() - t0
                self._counter += 1
                cnt = self._counter
                burst = self._burst_active
                for role in ("leader", "follower"):
                    cfg = self._targets[role]
                    armed = self._armed[role]
                    thr = cfg["thr"] if armed else 0
                    base_pwm = int(max(0, min(1023, thr * 1.023)))
                    wobble = math.sin(elapsed * 2.2 + (0.9 if role == "follower" else 0.0))
                    roll = round(cfg["roll"] + wobble * (1.4 if armed else 0.25), 2)
                    pitch = round(cfg["pitch"] + math.cos(elapsed * 1.7) * (1.1 if armed else 0.2), 2)
                    alt = int(max(3, min(180, (cfg["alt"] if armed else 5) + math.sin(elapsed * 1.3) * (3 if armed else 0))))
                    motors = [
                        max(0, min(1023, base_pwm + int(roll * 6 - pitch * 5))),
                        max(0, min(1023, base_pwm + int(-roll * 6 - pitch * 5))),
                        max(0, min(1023, base_pwm + int(roll * 6 + pitch * 5))),
                        max(0, min(1023, base_pwm + int(-roll * 6 + pitch * 5))),
                    ]
                    self._emit({
                        "node": "ground",
                        "event": "telemetry",
                        "from": role,
                        "counter": cnt,
                        "roll_deg": roll,
                        "pitch_deg": pitch,
                        "alt_cm": alt,
                        "follower_authenticated": True,
                        "mpu_ok": True,
                        "tof_ok": True,
                        "tof_status": 0,
                        "motor_output_enabled": armed,
                        "last_reject": self._last_reject[role],
                        "k_gl_latency_ms": 14,
                        "k_lf_latency_ms": 18,
                        "motors": motors,
                    })
                self._emit({
                    "node": "ground",
                    "event": "telemetry",
                    "from": "malicious",
                    "counter": cnt,
                    "roll_deg": round(math.sin(elapsed * 0.7) * 0.3, 2),
                    "pitch_deg": round(math.cos(elapsed * 0.6) * 0.2, 2),
                    "range_cm": 42,
                    "follower_authenticated": False,
                    "mpu_ok": True,
                    "tof_ok": True,
                    "tof_status": 0,
                    "motor_output_enabled": False,
                    "last_reject": self._last_reject["malicious"],
                })
                if burst and cnt % 2 == 0:
                    self._emit({
                        "node": "ground",
                        "event": "attack_blocked",
                        "packet": "COMMAND",
                        "reason": "NOT_AUTHENTICATED",
                        "offender": "02:00:00:00:00:04",
                    })


class CommandWatchdog:
    def __init__(
        self,
        serial_manager: SerialManager,
        hub: EventHub,
        excel_logger: LiveExcelLogger | None = None,
    ) -> None:
        self.serial_manager = serial_manager
        self.hub = hub
        self.excel_logger = excel_logger
        self._lock = threading.Lock()
        self.states = {
            target: BrowserCommandState(controlTarget=target)
            for target in CONTROL_TARGETS
        }
        self.active_target = "leader"
        self.active_selection_version = 0
        self._last_logged_command: dict[str, tuple[Any, ...]] = {}
        self.last_heartbeat = time.monotonic()
        self._heartbeat_loss_latched = False
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="command-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.serial_manager.write_line("land all")

    def _target(self, value: Any = None) -> str:
        target = str(value or self.active_target).lower()
        return target if target in self.states else self.active_target

    def _payload_locked(self) -> dict[str, Any]:
        active = self.states[self.active_target]
        return {
            **asdict(active),
            "activeTarget": self.active_target,
            "selectionVersion": self.active_selection_version,
            "targets": {name: asdict(state) for name, state in self.states.items()},
        }

    def _publish_locked(self) -> None:
        self.hub.publish({"type": "commandState", **self._payload_locked()})

    def _zero_flight_commands_locked(self) -> dict[str, Any]:
        for state in self.states.values():
            state.armed = False
            state.throttle = 0
            state.rollDeg10 = 0
            state.pitchDeg10 = 0
            state.yawDeg10 = 0
            state.altitudeHold = 0
            state.visionEnabled = False
        return self._payload_locked()

    def update_state(self, data: dict[str, Any]) -> BrowserCommandState:
        with self._lock:
            target = self._target(data.get("controlTarget"))
            selection_version = clamp_int(
                data.get("selectionVersion"),
                0,
                2_147_483_647,
                self.active_selection_version,
            )
            if (
                bool(data.get("activeSelection", True))
                and selection_version >= self.active_selection_version
            ):
                self.active_target = target
                self.active_selection_version = selection_version
            state = self.states[target]
            self.last_heartbeat = time.monotonic()
            send_serial = not self._heartbeat_loss_latched
            if send_serial:
                state.throttle = clamp_int(data.get("throttle"), 0, 1000, state.throttle)
                state.rollDeg10 = clamp_int(data.get("rollDeg10"), -300, 300, state.rollDeg10)
                state.pitchDeg10 = clamp_int(data.get("pitchDeg10"), -300, 300, state.pitchDeg10)
                state.yawDeg10 = clamp_int(data.get("yawDeg10"), -500, 500, state.yawDeg10)
                state.altitudeCm = clamp_int(data.get("altitudeCm"), 10, 200, state.altitudeCm)
                state.altitudeHold = 1 if data.get("altitudeHold", state.altitudeHold) else 0
                state.armed = bool(data.get("armed", state.armed))
                state.visionEnabled = bool(data.get("visionEnabled", state.visionEnabled))
                if target == "malicious":
                    state.throttle = 0
                    state.rollDeg10 = 0
                    state.pitchDeg10 = 0
                    state.yawDeg10 = 0
                    state.altitudeHold = 0
                    state.armed = False
                    state.visionEnabled = False
            else:
                self._zero_flight_commands_locked()
                state = self.states[target]
            snapshot = BrowserCommandState(**asdict(state))
            payload = self._payload_locked()
            log_key = tuple(asdict(snapshot).values())
            should_log = self._last_logged_command.get(target) != log_key
            if should_log:
                self._last_logged_command[target] = log_key
        if send_serial:
            self.serial_manager.write_line(snapshot.serial_line())
        if should_log and self.excel_logger is not None:
            self.excel_logger.record_dashboard_event(
                {
                    "node": "dashboard",
                    "event": "flight_command_state",
                    "target": target,
                    **asdict(snapshot),
                }
            )
        self.hub.publish({"type": "commandState", **payload})
        return snapshot

    def heartbeat(self) -> None:
        with self._lock:
            self.last_heartbeat = time.monotonic()
        self.serial_manager.write_line("heartbeat")

    def arm(self, control_target: Any = None) -> None:
        with self._lock:
            target = self._target(control_target)
            self.active_target = target
            state = self.states[target]
            state.armed = target != "malicious"
            state.throttle = 0
            self._heartbeat_loss_latched = False
            self.last_heartbeat = time.monotonic()
            payload = self._payload_locked()
        if target == "malicious":
            self.serial_manager.write_line(state.serial_line())
        else:
            self.serial_manager.write_line(f"arm {CONTROL_TARGET_IDS[target]}")
        self.hub.publish({"type": "commandState", **payload})

    def disarm(self, control_target: Any = None) -> None:
        with self._lock:
            target = self._target(control_target)
            self.active_target = target
            state = self.states[target]
            state.armed = False
            state.throttle = 0
            self._heartbeat_loss_latched = False
            self.last_heartbeat = time.monotonic()
            payload = self._payload_locked()
        self.serial_manager.write_line(f"disarm {CONTROL_TARGET_IDS[target]}")
        self.hub.publish({"type": "commandState", **payload})

    def land_all(self) -> None:
        with self._lock:
            self._heartbeat_loss_latched = True
            payload = self._zero_flight_commands_locked()
        self.serial_manager.write_line("land all")
        self.hub.publish({"type": "commandState", **payload})

    def disarm_all(self) -> None:
        with self._lock:
            for state in self.states.values():
                state.armed = False
                state.throttle = 0
            self._heartbeat_loss_latched = False
            self.last_heartbeat = time.monotonic()
            payload = self._payload_locked()
        self.serial_manager.write_line("disarm all")
        self.hub.publish({"type": "commandState", **payload})

    def leadership_changed(self, elected: bool) -> None:
        with self._lock:
            self.active_target = "leader"
            self.active_selection_version += 1
            self._heartbeat_loss_latched = False
            self.last_heartbeat = time.monotonic()
            payload = self._zero_flight_commands_locked()
        self.serial_manager.write_line("disarm all")
        self.hub.publish({"type": "commandState", **payload})
        self.hub.publish(
            {
                "type": "event",
                "event": {
                    "ts": now_ms(),
                    "text": (
                        "Elected Leader control enabled; separate Follower control disabled"
                        if elected
                        else "Primary Leader restored; normal Leader and Follower controls reset"
                    ),
                    "level": "info",
                    "category": "control",
                },
            }
        )

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._payload_locked() | {
                "lastHeartbeatAgeMs": int((time.monotonic() - self.last_heartbeat) * 1000)
            }

    def _run(self) -> None:
        while not self._stop.is_set():
            time.sleep(0.1)
            with self._lock:
                heartbeat_age = time.monotonic() - self.last_heartbeat
                should_land = (
                    any(state.armed for state in self.states.values())
                    and not self._heartbeat_loss_latched
                    and heartbeat_age > HEARTBEAT_TIMEOUT_S
                )
                if should_land:
                    self._heartbeat_loss_latched = True
                    payload = self._zero_flight_commands_locked()
                    self.last_heartbeat = time.monotonic()
            if should_land:
                self.serial_manager.write_line("land all")
                self.hub.publish(
                    {
                        "type": "event",
                        "event": {
                            "ts": now_ms(),
                            "text": "Browser heartbeat lost; onboard safe landing requested",
                            "level": "warn",
                            "category": "control",
                        },
                    }
                )
                self.hub.publish({"type": "commandState", **payload})


class AppContext:
    def __init__(
        self,
        preferred_port: str | None,
        baud: int,
        excel_path: Path | None,
        enable_excel: bool = True,
        demo_mode: bool = False,
    ) -> None:
        self.hub = EventHub()
        self.demo_mode = demo_mode
        self.excel_logger = (
            LiveExcelLogger(excel_path) if (enable_excel and excel_path is not None) else None
        )
        self.dashboard = DashboardState(self.hub, self.excel_logger)
        self.serial: Any = (
            DemoSerialManager(self.dashboard, self.hub)
            if demo_mode
            else SerialManager(self.dashboard, self.hub, preferred_port, baud)
        )
        self.watchdog = CommandWatchdog(self.serial, self.hub, self.excel_logger)
        self.dashboard.on_leadership_change = self.watchdog.leadership_changed

    def snapshot(self) -> dict[str, Any]:
        return {
            "serial": self.serial.snapshot(),
            "dashboard": self.dashboard.snapshot(),
            "command": self.watchdog.snapshot(),
        }

    def stop(self) -> None:
        self.watchdog.stop()
        self.serial.stop()
        if self.excel_logger is not None:
            self.excel_logger.stop()


APP: AppContext | None = None


class Handler(BaseHTTPRequestHandler):
    server_version = "SwarmAuthWeb/1.0"
    disable_nagle_algorithm = True

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def address_string(self) -> str:
        return self.client_address[0]

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/events":
            self._serve_events()
            return
        if parsed.path == "/api/status":
            self._send_json(APP.snapshot())
            return
        if parsed.path == "/api/ports":
            self._send_json({"ports": APP.serial.ports()})
            return
        self._serve_static(parsed.path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        try:
            data = self._read_json()
        except ValueError as exc:
            self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        if parsed.path == "/api/command":
            command = str(data.get("command", "")).strip().lower()
            if not command:
                self._send_json({"ok": False, "error": "missing command"}, HTTPStatus.BAD_REQUEST)
                return
            control_target = str(data.get("controlTarget", "")).strip().lower()
            if command in ATTACK_COMMANDS and control_target != "malicious":
                self._send_json(
                    {"ok": False, "error": "attack controls require the Malicious target"},
                    HTTPStatus.FORBIDDEN,
                )
                return
            if command == "auth":
                APP.dashboard.mark_auth_requested()
            if command in ATTACK_COMMANDS:
                APP.dashboard.mark_attack_command(command)
            if command == "arm":
                APP.watchdog.arm(data.get("controlTarget"))
                self._send_json({"ok": True})
                return
            if command == "disarm":
                APP.watchdog.disarm(data.get("controlTarget"))
                self._send_json({"ok": True})
                return
            if command == "disarm_all":
                APP.watchdog.disarm_all()
                self._send_json({"ok": True})
                return
            if command == "land_all":
                APP.watchdog.land_all()
                self._send_json({"ok": True})
                return
            ok = APP.serial.write_line(command)
            self._send_json({"ok": ok})
            return

        if parsed.path == "/api/state":
            state = APP.watchdog.update_state(data)
            self._send_json({"ok": True, "state": asdict(state)})
            return

        if parsed.path == "/api/heartbeat":
            APP.watchdog.heartbeat()
            self._send_json({"ok": True})
            return

        if parsed.path == "/api/connect":
            port = data.get("port")
            APP.serial.set_preferred_port(str(port).strip() if port else None)
            self._send_json({"ok": True, "serial": APP.serial.snapshot()})
            return

        if parsed.path == "/api/disconnect":
            APP.watchdog.land_all()
            time.sleep(0.06)
            APP.serial.disconnect(manual=True)
            self._send_json({"ok": True})
            return

        self._send_json({"ok": False, "error": "not found"}, HTTPStatus.NOT_FOUND)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        body = self.rfile.read(length)
        try:
            parsed = json.loads(body.decode("utf-8"))
        except json.JSONDecodeError as exc:
            text = body.decode("utf-8", errors="replace").strip()
            query_style = parse_qs(text)
            if "command" in query_style:
                return {"command": query_style["command"][0]}
            raise ValueError(f"invalid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _serve_static(self, path: str) -> None:
        if path in {"", "/"}:
            target = WEB_ROOT / "index.html"
        else:
            target = (WEB_ROOT / path.lstrip("/")).resolve()
            if WEB_ROOT not in target.parents and target != WEB_ROOT:
                self.send_error(HTTPStatus.FORBIDDEN)
                return
        if not target.exists() or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        mime, _ = mimetypes.guess_type(str(target))
        payload = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _serve_events(self) -> None:
        client = APP.hub.subscribe()
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self._send_sse({"type": "snapshot", "snapshot": APP.snapshot()})
            while True:
                try:
                    payload = client.get(timeout=15.0)
                    self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                except queue.Empty:
                    self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()
        except (OSError, TimeoutError):
            pass
        finally:
            APP.hub.unsubscribe(client)

    def _send_sse(self, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, separators=(",", ":"))
        self.wfile.write(f"data: {encoded}\n\n".encode("utf-8"))
        self.wfile.flush()


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SwarmAuth localhost web dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", dest="serial_port", default=None, help="Optional ground bridge serial port, for example COM7")
    parser.add_argument("--http-port", type=int, default=8765)
    parser.add_argument("--baud", type=int, default=SERIAL_BAUD)
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run built-in 4-node simulator without physical ESP32 hardware",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="Automatically open the dashboard in your default web browser",
    )
    parser.add_argument(
        "--no-excel",
        action="store_true",
        help="Disable writing live telemetry to Drone_Live_Data.xlsx",
    )
    parser.add_argument(
        "--excel-log",
        type=Path,
        default=None,
        help="Live dashboard workbook path (default: project/Drone_Live_Data.xlsx)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    global APP
    args = parse_args(argv)
    log_lifecycle("main starting")
    enable_excel = (not args.no_excel) and (not args.demo or args.excel_log is not None)
    excel_path = args.excel_log or LIVE_EXCEL_PATH
    APP = AppContext(
        args.serial_port,
        args.baud,
        excel_path,
        enable_excel=enable_excel,
        demo_mode=args.demo,
    )

    server = ReusableThreadingHTTPServer((args.host, args.http_port), Handler)
    server.daemon_threads = True
    server.block_on_close = False
    url = f"http://{args.host}:{args.http_port}/"
    log_lifecycle(f"server created {url}")
    safe_print(f"SwarmAuth web dashboard: {url}")
    if args.demo:
        safe_print("Demo simulator mode active (--demo): 4 simulated ESP32 nodes connected.")
    elif serial is None:
        safe_print("pyserial is missing. Install it with: python -m pip install pyserial")
    else:
        safe_print("Serial auto-connect is enabled. Use --port COMx if multiple boards are connected.")
    if APP.excel_logger is None:
        safe_print("Excel live log: disabled (--no-excel)")
    else:
        excel_state = APP.excel_logger.snapshot()
        safe_print(
            f"Excel live log: {excel_state['path']} ({excel_state['status']})"
            if excel_state["enabled"]
            else f"Excel live log disabled: {excel_state['lastError']}"
        )

    if args.open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        log_lifecycle("server exiting")
        APP.stop()
        server.server_close()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        log_crash(exc)
        raise
