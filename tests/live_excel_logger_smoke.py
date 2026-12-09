import json
import tempfile
import sys
from pathlib import Path

from openpyxl import load_workbook

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dashboard.live_excel_logger import (
    AUTH_SHEET,
    PROTOCOL_SHEET,
    SENSOR_SHEET,
    SUMMARY_SHEET,
    LiveExcelLogger,
)
from dashboard.web_dashboard import DashboardState, EventHub


with tempfile.TemporaryDirectory() as temporary_dir:
    output = Path(temporary_dir) / "live.xlsx"
    logger = LiveExcelLogger(output, flush_interval_s=0.25)
    assert logger.enabled
    dashboard = DashboardState(EventHub(), logger)

    messages = [
        {
            "node": "ground",
            "event": "boot",
            "mac": "02:00:00:00:00:01",
            "target_channel": 6,
            "actual_channel": 6,
        },
        {
            "node": "ground",
            "event": "ground_auth_reply_sent",
            "leader": "02:00:00:00:00:03",
            "ok": True,
            "role": "leader",
        },
        {
            "node": "ground",
            "event": "ground_session_active",
            "leader": "02:00:00:00:00:03",
            "session": "A1B2C3D4",
            "role": "leader",
        },
        {
            "node": "ground",
            "event": "telemetry",
            "from": "leader",
            "counter": 42,
            "roll_deg": 1.2,
            "pitch_deg": -0.8,
            "alt_cm": 27,
            "battery_mv": 3820,
            "follower_authenticated": True,
            "mpu_ok": True,
            "tof_ok": True,
            "tof_status": 0,
            "motor_output_enabled": True,
            "last_reject": "NONE",
            "motors": [410, 420, 430, 440],
        },
        {
            "node": "ground",
            "event": "attack_blocked",
            "packet": "COMMAND",
            "reason": "BAD_TAG",
            "offender": "02:00:00:00:00:04",
        },
    ]
    for message in messages:
        dashboard.ingest_serial_line(json.dumps(message, separators=(",", ":")))
    logger.record_dashboard_event(
        {
            "node": "dashboard",
            "event": "flight_command_state",
            "target": "leader",
            "throttle": 620,
            "rollDeg10": -15,
            "pitchDeg10": 20,
            "yawDeg10": 5,
            "altitudeCm": 80,
            "altitudeHold": 0,
            "armed": True,
            "visionEnabled": False,
        }
    )

    logger.stop()
    assert output.exists()

    workbook = load_workbook(output, data_only=False)
    assert workbook.sheetnames == [SUMMARY_SHEET, SENSOR_SHEET, AUTH_SHEET, PROTOCOL_SHEET]
    assert workbook[SENSOR_SHEET].max_row == 2
    assert workbook[AUTH_SHEET].max_row == 5
    assert workbook[PROTOCOL_SHEET].max_row == 7

    sensor = workbook[SENSOR_SHEET]
    assert sensor["E2"].value == "leader"
    assert sensor["G2"].value == 1.2
    assert sensor["J2"].value == 27
    assert sensor["P2"].value == 410
    assert sensor["S2"].value == 440
    assert sensor["T2"].value == 40.1
    assert "Ground session ACTIVE" in sensor["X2"].value
    assert sensor["B2"].number_format == "@"
    assert sensor["C2"].number_format == "0"

    protocol = workbook[PROTOCOL_SHEET]
    assert protocol["S2"].value == 620
    assert protocol["T2"].value == 62
    assert protocol["U2"].value == -1.5
    assert protocol["Z2"].value == "YES"
    assert protocol["C2"].value >= protocol["C7"].value

    summary = workbook[SUMMARY_SHEET]
    assert summary["B4"].value == "LIVE"
    assert summary["A11"].value == "Leader"
    assert summary["E11"].value == 1.2
    assert summary["J11"].value == 410

print("live Excel logger smoke test passed")
