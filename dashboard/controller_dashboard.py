#!/usr/bin/env python3
"""Laptop control and live professor dashboard for the SwarmAuth demo.

Connect the fourth ESP32 running firmware/ground_bridge/ground_bridge.ino over USB:

    python run.py terminal --port COM7

Optional extras:
    pip install pyserial pygame opencv-python

The script runs without pygame or OpenCV, but serial needs pyserial.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass

try:
    import serial
except ImportError:  # pragma: no cover - user environment guard
    serial = None

try:
    import pygame
except ImportError:  # pragma: no cover - optional controller support
    pygame = None

try:
    import cv2
    import numpy as np
except ImportError:  # pragma: no cover - optional vision support
    cv2 = None
    np = None

if os.name == "nt":
    import msvcrt
else:
    import select
    import termios
    import tty


BUTTON_COMMANDS = {
    0: ("A", "auth", "start normal authentication"),
    1: ("B", "replay", "replay a previously valid follower command"),
    2: ("X", "attack badtag", "tamper a command so HMAC verification fails"),
    3: ("Y", "attack fakeauth", "malicious board attempts fake authentication"),
    4: ("LB", "attack burst", "malicious board sends a bounded unauthorized burst"),
    5: ("RB", "attack stop", "stop malicious burst"),
    8: ("Select", "toggle_arm", "toggle arm or disarm"),
    9: ("Start", "arm", "arm command path"),
}

MOTOR_LABELS = ("GPIO0 FL CCW", "GPIO1 FR CW", "GPIO3 RL CW", "GPIO10 RR CCW")
GAMEPAD_DEADZONE = 0.18
GAMEPAD_EXPO = 0.35
GAMEPAD_AXIS_LOCK_MIN = 0.24
GAMEPAD_AXIS_LOCK_RATIO = 0.55
GAMEPAD_DPAD_BUTTON_UP = 12
GAMEPAD_DPAD_BUTTON_DOWN = 13
GAMEPAD_ROLL_MAX_DEG10 = 220
GAMEPAD_PITCH_MAX_DEG10 = 220
GAMEPAD_YAW_MAX_DEG10 = 330
GAMEPAD_ROLL_SLEW_DEG10_PER_SEC = 1550
GAMEPAD_PITCH_SLEW_DEG10_PER_SEC = 1550
GAMEPAD_YAW_SLEW_DEG10_PER_SEC = 2300
GAMEPAD_THROTTLE_UP_PER_SEC = 420
GAMEPAD_THROTTLE_DOWN_PER_SEC = 1000
GAMEPAD_ALTITUDE_RATE_CM_PER_SEC = 35


@dataclass
class CommandState:
    throttle: int = 0
    roll_deg10: int = 0
    pitch_deg10: int = 0
    yaw_deg10: int = 0
    altitude_cm: int = 80
    altitude_hold: int = 0
    armed: bool = False
    vision_enabled: bool = False


class Dashboard:
    def __init__(self) -> None:
        self.events: deque[str] = deque(maxlen=16)
        self.telemetry: dict[str, dict] = {}
        self.attack_count = 0
        self.telemetry_count = 0
        self.k_gl_latency_ms: int | None = None
        self.k_lf_latency_ms: int | None = None
        self.last_serial_error = ""

    def add_event(self, text: str) -> None:
        timestamp = time.strftime("%H:%M:%S")
        self.events.appendleft(f"{timestamp}  {text}")

    def ingest(self, line: str) -> None:
        line = line.strip()
        if not line:
            return
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            self.add_event(line[:120])
            return

        event = msg.get("event", "message")
        node = msg.get("node", "?")

        if event == "telemetry":
            source = msg.get("from", node)
            self.telemetry[source] = msg
            self.telemetry_count += 1
            if source == "leader":
                if isinstance(msg.get("k_gl_latency_ms"), int):
                    self.k_gl_latency_ms = msg["k_gl_latency_ms"]
                if isinstance(msg.get("k_lf_latency_ms"), int):
                    self.k_lf_latency_ms = msg["k_lf_latency_ms"]
            return

        if event == "attack_blocked":
            self.attack_count += 1
            self.add_event(
                f"BLOCKED {msg.get('packet')} from {msg.get('offender')}: {msg.get('reason')}"
            )
            return

        if event in {
            "attack_tampered_hmac_sent",
            "attack_control_sent",
            "armed_requested",
            "disarmed",
            "peer_config",
            "leader_learned",
            "leader_beacon",
            "ground_auth_reply_sent",
            "ground_session_active",
            "auth_waiting_for_leader_hello",
            "waiting_for_leader_hello",
            "command_deferred",
            "boot",
            "help",
            "status",
        }:
            self.add_event(f"{node}: {event} {compact_dict(msg)}")
        elif "reject" in event or "failed" in event:
            self.add_event(f"{node}: {event} {compact_dict(msg)}")


def compact_dict(data: dict) -> str:
    keep = {k: v for k, v in data.items() if k not in {"node", "event", "commands"}}
    text = " ".join(f"{k}={v}" for k, v in keep.items())
    return text[:100]


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def shaped_axis(value: float, zone: float = GAMEPAD_DEADZONE, expo: float = GAMEPAD_EXPO) -> float:
    value = max(-1.0, min(1.0, value))
    magnitude = abs(value)
    if magnitude < zone:
        return 0.0
    scaled = (magnitude - zone) / (1.0 - zone)
    curved = scaled * ((1.0 - expo) + expo * scaled * scaled)
    return (1.0 if value >= 0.0 else -1.0) * curved


def isolate_stick(x_value: float, y_value: float) -> tuple[float, float]:
    abs_x = abs(x_value)
    abs_y = abs(y_value)
    filtered_x = x_value
    filtered_y = y_value

    if abs_y >= GAMEPAD_AXIS_LOCK_MIN and abs_x <= abs_y * GAMEPAD_AXIS_LOCK_RATIO:
        filtered_x = 0.0
    if abs_x >= GAMEPAD_AXIS_LOCK_MIN and abs_y <= abs_x * GAMEPAD_AXIS_LOCK_RATIO:
        filtered_y = 0.0

    return filtered_x, filtered_y


def dpad_altitude_direction(joy) -> int:
    direction = 0

    for index in range(joy.get_numhats()):
        _, hat_y = joy.get_hat(index)
        if hat_y > 0:
            direction += 1
        elif hat_y < 0:
            direction -= 1

    if joy.get_numbuttons() > GAMEPAD_DPAD_BUTTON_UP and joy.get_button(GAMEPAD_DPAD_BUTTON_UP):
        direction += 1
    if joy.get_numbuttons() > GAMEPAD_DPAD_BUTTON_DOWN and joy.get_button(GAMEPAD_DPAD_BUTTON_DOWN):
        direction -= 1

    return clamp(direction, -1, 1)


def axis_to_deg10(value: float, max_abs_deg10: int) -> int:
    return round(shaped_axis(value) * max_abs_deg10)


def slew_toward(current: float, target: float, max_delta: float) -> float:
    if abs(target - current) <= max_delta:
        return target
    return current + (max_delta if target > current else -max_delta)


def serial_reader(ser, out: queue.Queue[str], stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            raw = ser.readline()
            if raw:
                out.put(raw.decode("utf-8", errors="replace").strip())
        except Exception as exc:  # pragma: no cover - hardware path
            out.put(json.dumps({"node": "dashboard", "event": "serial_error", "error": str(exc)}))
            time.sleep(0.5)


class Keyboard:
    def __enter__(self) -> "Keyboard":
        self.old_settings = None
        if os.name != "nt":
            self.old_settings = termios.tcgetattr(sys.stdin)
            tty.setcbreak(sys.stdin.fileno())
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if os.name != "nt" and self.old_settings is not None:
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, self.old_settings)

    def get_key(self) -> str | None:
        if os.name == "nt":
            if not msvcrt.kbhit():
                return None
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0") and msvcrt.kbhit():
                ch += msvcrt.getwch()
            return ch

        ready, _, _ = select.select([sys.stdin], [], [], 0)
        if not ready:
            return None
        return sys.stdin.read(1)


class Controller:
    def __init__(self, dashboard: Dashboard, show_inputs: bool = False) -> None:
        self.dashboard = dashboard
        self.show_inputs = show_inputs
        self.joy = None
        self.prev_buttons: list[int] = []
        self.manual_roll_deg10 = 0.0
        self.manual_pitch_deg10 = 0.0
        self.manual_yaw_deg10 = 0.0
        self.last_poll = time.monotonic()

        if pygame is None:
            dashboard.add_event("pygame missing: controller disabled, keyboard still works")
            return

        pygame.init()
        pygame.joystick.init()
        if pygame.joystick.get_count() <= 0:
            dashboard.add_event("no controller detected, keyboard still works")
            return

        self.joy = pygame.joystick.Joystick(0)
        self.joy.init()
        self.prev_buttons = [0] * self.joy.get_numbuttons()
        dashboard.add_event(f"controller: {self.joy.get_name()}")

    def poll(self, state: CommandState, send_line) -> None:
        if self.joy is None:
            return

        pygame.event.pump()
        now = time.monotonic()
        dt = max(0.001, min(0.05, now - self.last_poll))
        self.last_poll = now

        for idx, (_, command, description) in BUTTON_COMMANDS.items():
            if idx >= self.joy.get_numbuttons():
                continue
            pressed = self.joy.get_button(idx)
            was_pressed = self.prev_buttons[idx]
            if pressed and not was_pressed:
                actual_command = command
                if command == "toggle_arm":
                    actual_command = "disarm" if state.armed else "arm"
                send_line(actual_command)
                self.dashboard.add_event(
                    f"button {BUTTON_COMMANDS[idx][0]}: {description} -> {actual_command}"
                )
                if actual_command == "arm":
                    state.armed = True
                    state.throttle = 0
                elif actual_command == "disarm":
                    state.armed = False
                    state.throttle = 0
            self.prev_buttons[idx] = pressed

        axis_count = self.joy.get_numaxes()
        if axis_count >= 2:
            left_x, left_y = isolate_stick(self.joy.get_axis(0), self.joy.get_axis(1))
            target_yaw = axis_to_deg10(left_x, GAMEPAD_YAW_MAX_DEG10)
            self.manual_yaw_deg10 = slew_toward(
                self.manual_yaw_deg10,
                target_yaw,
                GAMEPAD_YAW_SLEW_DEG10_PER_SEC * dt,
            )
            state.yaw_deg10 = round(self.manual_yaw_deg10)

            throttle_axis = shaped_axis(-left_y)
            if throttle_axis != 0:
                throttle_rate = GAMEPAD_THROTTLE_UP_PER_SEC if throttle_axis > 0 else GAMEPAD_THROTTLE_DOWN_PER_SEC
                state.throttle = round(clamp(state.throttle + throttle_axis * throttle_rate * dt, 0, 1000))

        right_x = None
        right_y = None
        if axis_count >= 5:
            right_x = self.joy.get_axis(3)
            right_y = self.joy.get_axis(4)
        elif axis_count >= 4:
            right_x = self.joy.get_axis(2)
            right_y = self.joy.get_axis(3)

        if right_x is not None and right_y is not None:
            right_x, right_y = isolate_stick(right_x, right_y)
            target_roll = axis_to_deg10(right_x, GAMEPAD_ROLL_MAX_DEG10)
            target_pitch = axis_to_deg10(-right_y, GAMEPAD_PITCH_MAX_DEG10)
            self.manual_roll_deg10 = slew_toward(
                self.manual_roll_deg10,
                target_roll,
                GAMEPAD_ROLL_SLEW_DEG10_PER_SEC * dt,
            )
            self.manual_pitch_deg10 = slew_toward(
                self.manual_pitch_deg10,
                target_pitch,
                GAMEPAD_PITCH_SLEW_DEG10_PER_SEC * dt,
            )
            state.roll_deg10 = round(self.manual_roll_deg10)
            state.pitch_deg10 = round(self.manual_pitch_deg10)

        altitude_direction = dpad_altitude_direction(self.joy)
        if altitude_direction:
            state.altitude_cm = round(clamp(
                state.altitude_cm + altitude_direction * GAMEPAD_ALTITUDE_RATE_CM_PER_SEC * dt,
                10,
                200,
            ))

        if self.show_inputs:
            axes = [round(self.joy.get_axis(i), 2) for i in range(self.joy.get_numaxes())]
            buttons = [self.joy.get_button(i) for i in range(self.joy.get_numbuttons())]
            self.dashboard.add_event(f"inputs axes={axes} buttons={buttons}")


class Vision:
    def __init__(self, camera_index: int, dashboard: Dashboard, invert_x: bool, invert_y: bool) -> None:
        self.dashboard = dashboard
        self.invert_x = invert_x
        self.invert_y = invert_y
        self.enabled = cv2 is not None and np is not None
        self.cap = None
        self.last_seen = 0.0
        self.correction_roll = 0
        self.correction_pitch = 0

        if not self.enabled:
            dashboard.add_event("OpenCV missing: camera stabilization disabled")
            return

        self.cap = cv2.VideoCapture(camera_index)
        if not self.cap.isOpened():
            self.enabled = False
            dashboard.add_event("camera not available: vision disabled")
            return
        dashboard.add_event("camera ready: track a bright green marker")

    def poll(self, state: CommandState) -> None:
        if not self.enabled or self.cap is None:
            return
        ok, frame = self.cap.read()
        if not ok:
            return

        h, w = frame.shape[:2]
        hsv = cv2.cvtColor(frame, cv2.COLOR_BGR2HSV)
        mask = cv2.inRange(hsv, (40, 70, 70), (85, 255, 255))
        mask = cv2.erode(mask, None, iterations=1)
        mask = cv2.dilate(mask, None, iterations=2)
        contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

        target = None
        if contours:
            contour = max(contours, key=cv2.contourArea)
            area = cv2.contourArea(contour)
            if area > 80:
                moments = cv2.moments(contour)
                if moments["m00"]:
                    cx = int(moments["m10"] / moments["m00"])
                    cy = int(moments["m01"] / moments["m00"])
                    target = (cx, cy, area)

        cv2.line(frame, (w // 2 - 20, h // 2), (w // 2 + 20, h // 2), (255, 255, 255), 1)
        cv2.line(frame, (w // 2, h // 2 - 20), (w // 2, h // 2 + 20), (255, 255, 255), 1)

        if target:
            cx, cy, area = target
            err_x = (cx - w / 2) / (w / 2)
            err_y = (cy - h / 2) / (h / 2)
            if self.invert_x:
                err_x *= -1
            if self.invert_y:
                err_y *= -1
            self.correction_roll = int(clamp(int(-err_x * 180), -180, 180))
            self.correction_pitch = int(clamp(int(err_y * 180), -180, 180))
            self.last_seen = time.monotonic()
            cv2.circle(frame, (cx, cy), 12, (0, 255, 0), 2)
            cv2.putText(frame, f"marker area={int(area)}", (12, 28),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.7, (0, 255, 0), 2)
        elif time.monotonic() - self.last_seen > 0.4:
            self.correction_roll = 0
            self.correction_pitch = 0

        if state.vision_enabled:
            state.roll_deg10 = clamp(state.roll_deg10 + self.correction_roll, -300, 300)
            state.pitch_deg10 = clamp(state.pitch_deg10 + self.correction_pitch, -300, 300)

        cv2.putText(frame, f"vision {'ON' if state.vision_enabled else 'OFF'}",
                    (12, h - 16), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2)
        cv2.imshow("SwarmAuth camera", frame)
        cv2.waitKey(1)

    def close(self) -> None:
        if self.cap is not None:
            self.cap.release()
        if self.enabled:
            cv2.destroyAllWindows()


def render(dashboard: Dashboard, state: CommandState) -> None:
    sys.stdout.write("\033[2J\033[H")
    print("SwarmAuth live demo")
    print("=" * 78)
    print(
        f"armed={state.armed} throttle={state.throttle:4d}/1000 "
        f"roll={state.roll_deg10 / 10:5.1f} pitch={state.pitch_deg10 / 10:5.1f} "
        f"yaw={state.yaw_deg10 / 10:5.1f} alt={state.altitude_cm:3d}cm "
        f"vision={'on' if state.vision_enabled else 'off'}"
    )
    k_gl = "n/a" if dashboard.k_gl_latency_ms is None else f"{dashboard.k_gl_latency_ms} ms"
    k_lf = "n/a" if dashboard.k_lf_latency_ms is None else f"{dashboard.k_lf_latency_ms} ms"
    print(
        f"telemetry={dashboard.telemetry_count}  blocked_attacks={dashboard.attack_count}  "
        f"K_GL={k_gl}  K_LF={k_lf}"
    )
    print()
    for source in ("leader", "follower"):
        msg = dashboard.telemetry.get(source)
        if not msg:
            print(f"{source:8s}: waiting for telemetry")
            continue
        motors = msg.get("motors", [])
        motor_text = ", ".join(
            f"{label}={motors[index] if index < len(motors) else 'n/a'}"
            for index, label in enumerate(MOTOR_LABELS)
        )
        print(
            f"{source:8s}: auth={msg.get('follower_authenticated', msg.get('auth', 'n/a'))} "
            f"alt={msg.get('alt_cm', 'n/a')}cm roll={msg.get('roll_deg', 'n/a')} "
            f"pitch={msg.get('pitch_deg', 'n/a')} reject={msg.get('last_reject', 'n/a')} "
            f"mpu={msg.get('mpu_ok', 'n/a')} tof={msg.get('tof_ok', 'n/a')} pwm={msg.get('motor_output_enabled', 'n/a')} "
            f"motors=[{motor_text}]"
        )
    print()
    print("Controller: A auth | B replay | X bad HMAC | Y fake auth | LB burst | RB stop | Select arm/disarm | Start arm")
    print("Keyboard: q quit | a auth | m arm | space disarm | r replay | x bad HMAC | y fake auth | b burst | n stop")
    print("          u/j throttle up/down | v toggle vision | +/- altitude")
    print()
    print("Recent events")
    print("-" * 78)
    for event in dashboard.events:
        print(event[:78])
    sys.stdout.flush()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SwarmAuth controller and live dashboard")
    parser.add_argument("--port", required=True, help="Ground bridge serial port, for example COM7")
    parser.add_argument("--baud", type=int, default=115200)
    parser.add_argument("--camera", type=int, default=0)
    parser.add_argument("--vision", action="store_true", help="Enable camera marker stabilization at startup")
    parser.add_argument("--invert-x", action="store_true", help="Flip camera roll correction sign")
    parser.add_argument("--invert-y", action="store_true", help="Flip camera pitch correction sign")
    parser.add_argument("--show-inputs", action="store_true", help="Log raw controller axes/buttons")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if serial is None:
        print("pyserial is required: python -m pip install pyserial")
        return 2

    dashboard = Dashboard()
    state = CommandState(vision_enabled=args.vision)
    stop = threading.Event()
    lines: queue.Queue[str] = queue.Queue()

    try:
        ser = serial.Serial(args.port, args.baud, timeout=0.02, write_timeout=0.05)
    except Exception as exc:
        print(f"Could not open {args.port}: {exc}")
        return 2

    def send_line(text: str) -> None:
        ser.write((text.strip() + "\n").encode("utf-8"))

    reader = threading.Thread(target=serial_reader, args=(ser, lines, stop), daemon=True)
    reader.start()
    controller = Controller(dashboard, show_inputs=args.show_inputs)
    vision = Vision(args.camera, dashboard, args.invert_x, args.invert_y)

    last_send = 0.0
    last_render = 0.0

    try:
        with Keyboard() as keyboard:
            send_line("auth")
            while not stop.is_set():
                while True:
                    try:
                        dashboard.ingest(lines.get_nowait())
                    except queue.Empty:
                        break

                key = keyboard.get_key()
                if key:
                    key = key.lower()
                    if key == "q":
                        break
                    elif key == "a":
                        dashboard.auth_requested_at = time.monotonic()
                        send_line("auth")
                    elif key == "m":
                        state.armed = True
                        send_line("arm")
                    elif key == " ":
                        state.armed = False
                        state.throttle = 0
                        send_line("disarm")
                    elif key == "r":
                        send_line("replay")
                    elif key == "x":
                        send_line("attack badtag")
                    elif key == "y":
                        send_line("attack fakeauth")
                    elif key == "b":
                        send_line("attack burst")
                    elif key == "n":
                        send_line("attack stop")
                    elif key == "u":
                        state.throttle = clamp(state.throttle + 20, 0, 1000)
                    elif key == "j":
                        state.throttle = clamp(state.throttle - 20, 0, 1000)
                    elif key == "+" or key == "=":
                        state.altitude_cm = clamp(state.altitude_cm + 5, 10, 200)
                    elif key == "-":
                        state.altitude_cm = clamp(state.altitude_cm - 5, 10, 200)
                    elif key == "v":
                        state.vision_enabled = not state.vision_enabled

                controller.poll(state, send_line)
                vision.poll(state)

                now = time.monotonic()
                if now - last_send >= 0.02:
                    last_send = now
                    send_line(
                        f"cmd {state.throttle} {state.roll_deg10} {state.pitch_deg10} "
                        f"{state.yaw_deg10} {state.altitude_cm} {state.altitude_hold}"
                    )
                if now - last_render >= 0.25:
                    last_render = now
                    render(dashboard, state)

                time.sleep(0.005)
    finally:
        stop.set()
        try:
            send_line("disarm")
        except Exception:
            pass
        vision.close()
        ser.close()
        if pygame is not None:
            pygame.quit()

    print("\nDashboard closed; disarm command sent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
