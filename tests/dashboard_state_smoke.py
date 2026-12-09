from __future__ import annotations

import sys
import threading
import time
import json
from collections import deque
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "dashboard"))

import web_dashboard as dashboard  # noqa: E402


assert "replay" in dashboard.ATTACK_COMMANDS
assert "attack badtag" in dashboard.ATTACK_COMMANDS
assert dashboard.tof_status_text({"tof_ok": True, "tof_status": 252}) == "holding last range"
assert dashboard.tof_status_text({"tof_ok": True, "tof_status": 0}) == "range OK"

history_state = dashboard.DashboardState(dashboard.EventHub())
for index in range(100):
    history_state.add_event(f"event {index}")
assert history_state.events.maxlen is None
assert len(history_state.events) == 100

dashboard_html = (ROOT / "dashboard" / "web" / "index.html").read_text(encoding="utf-8")
assert '<details class="panel log-panel"' in dashboard_html
assert "clearLogBtn" not in dashboard_html
assert "kGlLatencyMetric" in dashboard_html
assert "kLfLatencyMetric" in dashboard_html
assert "K_GL live latency" in dashboard_html
assert "K_LF live latency" in dashboard_html
assert "auth latency" not in dashboard_html
assert "maliciousPwm" not in dashboard_html
assert "maliciousMotors" not in dashboard_html
assert "maliciousAlt" not in dashboard_html
assert "maliciousRange" in dashboard_html
assert "maliciousTof" in dashboard_html
assert "maliciousRoll" in dashboard_html
assert "maliciousPitch" in dashboard_html

dashboard_app = (ROOT / "dashboard" / "web" / "app.js").read_text(encoding="utf-8")
assert 'els.maliciousRoll.textContent = message.roll_deg == null' in dashboard_app
assert 'els.maliciousPitch.textContent = message.pitch_deg == null' in dashboard_app

malicious_source = (
    ROOT / "firmware" / "malicious_node" / "malicious_node.ino"
).read_text(encoding="utf-8")
ground_source = (
    ROOT / "firmware" / "ground_bridge" / "ground_bridge.ino"
).read_text(encoding="utf-8")
leader_source = (
    ROOT / "firmware" / "leader_drone" / "leader_drone.ino"
).read_text(encoding="utf-8")
follower_source = (
    ROOT / "firmware" / "follower_drone" / "follower_drone.ino"
).read_text(encoding="utf-8")
quad_control_source = (
    ROOT / "firmware" / "common" / "quad_control.h"
).read_text(encoding="utf-8")
radio_source = (
    ROOT / "firmware" / "common" / "swarmauth_common.h"
).read_text(encoding="utf-8")
config_source = (
    ROOT / "firmware" / "common" / "swarmauth_config.h"
).read_text(encoding="utf-8")
assert "MALICIOUS_MPU_CAL_DURATION_MS = 3000" in malicious_source
assert "QC_GYRO_CAL_DURATION_MS = 3000" in quad_control_source
assert "SA_ESPNOW_CHANNEL = 6" in radio_source
assert "bool saForceRadioChannel" in radio_source
assert "volatile uint8_t diff = 0" in radio_source
assert "saForceRadioChannel(&actualChannel)" in leader_source
assert 'while (!saInitRadio("leader_drone"))' in leader_source
assert "bool calibrateMaliciousMpu()" in malicious_source
assert "packet.rollDeg10" in malicious_source
assert "packet.pitchDeg10" in malicious_source
assert "#define QC_ENABLE_MOTORS 0" in config_source
assert "GROUND_MAC[6]    = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01}" in config_source
assert "LEADER_MAC[6]    = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02}" in config_source
assert "FOLLOWER_MAC[6]  = {0x02, 0x00, 0x00, 0x00, 0x00, 0x03}" in config_source
assert "MALICIOUS_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x04}" in config_source

state = dashboard.DashboardState(dashboard.EventHub())
state.ground_session_active = True
state.link_seen_ms["leader"] = dashboard.now_ms()
links = state.links_snapshot()
assert links["leader"]["active"] is True
assert state.protocol["groundLink"] == "Authenticated leader session active"

state.link_seen_ms["leader"] = dashboard.now_ms() - dashboard.LINK_ACTIVE_MS - 1
links = state.links_snapshot()
assert links["leader"]["active"] is False
assert "stale" in state.protocol["groundLink"]

channel_state = dashboard.DashboardState(dashboard.EventHub())
channel_state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "ground_radio_probe",
    "rx_frames": 10,
    "rx_queue_drops": 0,
    "leader_tx_success": 2,
    "leader_tx_failure": 1,
    "target_channel": 6,
    "actual_channel": 6,
}))
assert channel_state.protocol["targetChannel"] == 6
assert channel_state.protocol["actualChannel"] == 6
assert channel_state.protocol["channel"] == 6
assert any("channel=6" in event["text"] for event in channel_state.events)

unknown_telemetry_state = dashboard.DashboardState(dashboard.EventHub())
unknown_telemetry_state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "telemetry",
    "from": "",
    "counter": 1,
}))
assert "" not in unknown_telemetry_state.telemetry
assert any("Ignored telemetry" in event["text"] for event in unknown_telemetry_state.events)

gap_state = dashboard.DashboardState(dashboard.EventHub())
gap_state.link_seen_ms["leader"] = dashboard.now_ms() - dashboard.LINK_GAP_WARN_MS - 200
gap_state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "telemetry",
    "from": "leader",
    "counter": 2,
}))
links = gap_state.links_snapshot()
assert links["leader"]["gapMs"] >= dashboard.LINK_GAP_WARN_MS
assert any("telemetry gap" in event["text"] for event in gap_state.events)

state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "telemetry",
    "from": "leader",
    "follower_authenticated": True,
    "mpu_ok": True,
    "tof_ok": True,
    "tof_status": 0,
    "k_gl_latency_ms": 41,
    "k_lf_latency_ms": 73,
}))
assert state.last_follower_auth_flag is True
assert state.snapshot()["kGlLatencyMs"] == 41
assert state.snapshot()["kLfLatencyMs"] == 73
assert any("Swarm-Link active" in event["text"] for event in state.events)

state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "telemetry",
    "from": "leader",
    "follower_authenticated": True,
    "k_gl_latency_ms": 57,
    "k_lf_latency_ms": 88,
}))
assert state.snapshot()["kGlLatencyMs"] == 49
assert state.snapshot()["kLfLatencyMs"] == 81

state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "telemetry",
    "from": "leader",
    "follower_authenticated": True,
    "k_gl_latency_ms": 53,
    "k_lf_latency_ms": 79,
}))
assert state.snapshot()["kGlLatencyMs"] == 50
assert state.snapshot()["kLfLatencyMs"] == 80
assert state.telemetry["leader"]["k_gl_latency_ms"] == 50
assert state.telemetry["leader"]["k_lf_latency_ms"] == 80

malicious_state = dashboard.DashboardState(dashboard.EventHub())
malicious_state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "telemetry",
    "from": "malicious",
    "authenticated": True,
    "mpu_ok": True,
    "roll_deg": 12.3,
    "pitch_deg": -4.5,
    "range_cm": 42,
    "tof_ok": True,
    "tof_status": 0,
}))
assert any("Malicious telemetry accepted: MPU=yes" in event["text"]
           for event in malicious_state.events)
assert any("roll=12.3 deg" in event["text"] for event in malicious_state.events)
assert any("pitch=-4.5 deg" in event["text"] for event in malicious_state.events)
assert any("ToF=range OK" in event["text"] for event in malicious_state.events)
assert all("PWM=" not in event["text"] for event in malicious_state.events)
assert malicious_state.telemetry["malicious"]["roll_deg"] == 12.3
assert malicious_state.telemetry["malicious"]["pitch_deg"] == -4.5

state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "ground_session_active",
    "leader": "02:00:00:00:00:03",
    "session": "1234ABCD",
    "role": "follower",
    "elected": True,
    "priority": 1,
}))
links = state.links_snapshot()
assert state.protocol["activeLeaderRole"] == "follower"
assert state.protocol["backupLeaderActive"] is True
assert "Elected Leader" in state.protocol["leaderElection"]
assert links["leader"]["active"] is True
assert links["leader"]["displayLabel"] == "Elected Leader"
assert links["follower"]["active"] is False
assert "Unavailable" in links["follower"]["detail"]

transition_state = dashboard.DashboardState(dashboard.EventHub())
transitions = []
transition_state.on_leadership_change = transitions.append
transition_state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "leader_selected",
    "leader": "02:00:00:00:00:03",
    "role": "follower",
    "elected": True,
    "priority": 1,
    "reason": "primary_lease_expired",
}))
transition_state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "leader_failover_selected",
    "leader": "02:00:00:00:00:03",
    "role": "follower",
    "priority": 1,
}))
transition_state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "leader_selected",
    "leader": "02:00:00:00:00:02",
    "role": "leader",
    "elected": False,
    "priority": 0,
    "reason": "primary_returned",
}))
assert transitions == [True, False]

replay_state = dashboard.DashboardState(dashboard.EventHub())
replay_state.protocol["groundMac"] = "02:00:00:00:00:01"
replay_state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "attack_blocked",
    "packet": "COMMAND",
    "reason": "REPLAY_COUNTER",
    "offender": "02:00:00:00:00:01",
}))
assert replay_state.attack_count == 0
assert any("stale packet ignored" in event["text"] for event in replay_state.events)

replay_state.protocol["configuredLeader"] = "02:00:00:00:00:02"
replay_state.mark_attack_command("replay")
replay_state.ingest_serial_line(json.dumps({
    "node": "ground",
    "event": "attack_blocked",
    "packet": "COMMAND",
    "reason": "REPLAY_COUNTER",
    "offender": "02:00:00:00:00:02",
}))
assert replay_state.attack_count == 1
assert any("Attack blocked" in event["text"] for event in replay_state.events)


class NullDashboard:
    def add_event(self, *_args, **_kwargs) -> None:
        pass


class FakeSerial:
    def __init__(self) -> None:
        self.lines = []

    def write_line(self, line: str) -> bool:
        self.lines.append(line)
        return True


manager = dashboard.SerialManager.__new__(dashboard.SerialManager)
manager.dashboard = NullDashboard()
manager.hub = dashboard.EventHub()
manager._lock = threading.Lock()
manager._serial = object()
manager._pending_motion = {}
manager._pending_motion_order = deque()
manager._pending_control = deque(maxlen=16)
manager._pending_auth = False
manager._pending_other = deque(maxlen=8)
manager._last_motion_write = time.monotonic()

assert manager.write_line("arm 0")
assert manager.write_line("disarm 0")
assert manager.write_line("arm 1")
assert list(manager._pending_control) == ["disarm 0", "arm 1"]

original_timeout = dashboard.HEARTBEAT_TIMEOUT_S
dashboard.HEARTBEAT_TIMEOUT_S = 0.12
fake_serial = FakeSerial()
watchdog = dashboard.CommandWatchdog(fake_serial, dashboard.EventHub())
try:
    with watchdog._lock:
        watchdog.states["leader"].armed = True
        watchdog.states["leader"].throttle = 600
        watchdog.last_heartbeat = time.monotonic() - 1.0

    deadline = time.monotonic() + 1.0
    while "land all" not in fake_serial.lines and time.monotonic() < deadline:
        time.sleep(0.02)
    assert fake_serial.lines.count("land all") == 1
    snapshot = watchdog.snapshot()
    assert snapshot["targets"]["leader"]["armed"] is False
    assert snapshot["targets"]["leader"]["throttle"] == 0

    time.sleep(0.35)
    assert fake_serial.lines.count("land all") == 1

    fake_serial.lines.clear()
    latched = watchdog.update_state({
        "controlTarget": "leader",
        "throttle": 700,
        "rollDeg10": 100,
        "armed": True,
    })
    assert latched.throttle == 0
    assert latched.armed is False
    assert fake_serial.lines == []

    watchdog.arm("leader")
    assert fake_serial.lines[-1] == "arm 0"
    assert watchdog.snapshot()["targets"]["leader"]["armed"] is True

    malicious = watchdog.update_state({
        "controlTarget": "malicious",
        "selectionVersion": 3,
        "activeSelection": True,
        "throttle": 900,
        "rollDeg10": 200,
        "armed": True,
        "visionEnabled": True,
    })
    assert malicious.armed is False
    assert malicious.throttle == 0
    assert malicious.rollDeg10 == 0
    assert watchdog.snapshot()["activeTarget"] == "malicious"
    watchdog.update_state({
        "controlTarget": "leader",
        "selectionVersion": 2,
        "activeSelection": True,
    })
    assert watchdog.snapshot()["activeTarget"] == "malicious"

    watchdog.leadership_changed(True)
    leadership_snapshot = watchdog.snapshot()
    assert fake_serial.lines[-1] == "disarm all"
    assert leadership_snapshot["activeTarget"] == "leader"
    assert all(not target["armed"] for target in leadership_snapshot["targets"].values())
    assert all(target["throttle"] == 0 for target in leadership_snapshot["targets"].values())
finally:
    watchdog._stop.set()
    watchdog._thread.join(timeout=1.0)
    dashboard.HEARTBEAT_TIMEOUT_S = original_timeout

demo_ctx = dashboard.AppContext(None, 115200, None, enable_excel=False, demo_mode=True)
try:
    assert demo_ctx.serial.snapshot()["port"] == "DEMO"
    assert demo_ctx.serial.write_line("auth") is True
    assert demo_ctx.serial.write_line("attack badtag") is True
    assert demo_ctx.serial.write_line("replay") is True
    time.sleep(0.25)
    snap = demo_ctx.snapshot()
    assert snap["dashboard"]["attackCount"] >= 2
    assert snap["dashboard"]["telemetryCount"] >= 1
finally:
    demo_ctx.stop()

print("dashboard state smoke test passed")
