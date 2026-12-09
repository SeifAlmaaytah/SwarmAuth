#!/usr/bin/env python3
"""Unified SwarmAuth launcher.

Examples:
    python run.py                     # Start web dashboard and open browser
    python run.py --port COM7         # Pin Ground Bridge serial port
    python run.py web --no-browser    # Start server without opening browser
    python run.py terminal --port COM7
    python run.py test                # Run all Python and Node.js smoke tests
    python run.py check               # Check environment, packages, and COM ports
"""

from __future__ import annotations

import argparse
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUBCOMMANDS = {"web", "terminal", "test", "check"}


def run_web(args: argparse.Namespace) -> int:
    from dashboard.web_dashboard import main as web_main

    forward: list[str] = [
        "--host",
        args.host,
        "--http-port",
        str(args.http_port),
        "--baud",
        str(args.baud),
    ]
    if args.port:
        forward.extend(["--port", args.port])
    if args.demo:
        forward.append("--demo")
    if not args.no_browser:
        forward.append("--open")
    if args.no_excel:
        forward.append("--no-excel")
    if args.excel_log:
        forward.extend(["--excel-log", str(args.excel_log)])
    return web_main(forward)


def run_terminal(extra_args: list[str]) -> int:
    script = ROOT / "dashboard" / "controller_dashboard.py"
    return subprocess.call([sys.executable, str(script), *extra_args], cwd=str(ROOT))


def run_tests() -> int:
    suites: list[tuple[str, list[str]]] = [
        ("Dashboard State Smoke Test", [sys.executable, str(ROOT / "tests" / "dashboard_state_smoke.py")]),
        ("Live Excel Logger Smoke Test", [sys.executable, str(ROOT / "tests" / "live_excel_logger_smoke.py")]),
    ]
    node_exe = shutil.which("node")
    if node_exe:
        suites.append(
            ("Visual Tracking Smoke Test", [node_exe, str(ROOT / "tests" / "visual_tracking_smoke.mjs")])
        )
    else:
        print("[SKIP] Node.js not found on PATH; skipping tests/visual_tracking_smoke.mjs")

    failures = 0
    for name, cmd in suites:
        print(f"==> Running {name}...")
        res = subprocess.run(cmd, cwd=str(ROOT))
        if res.returncode == 0:
            print(f"[PASS] {name}")
        else:
            print(f"[FAIL] {name} (exit code {res.returncode})")
            failures += 1

    print(f"\nSummary: {len(suites) - failures}/{len(suites)} test suites passed.")
    return 1 if failures else 0


def run_check() -> int:
    print(f"Repository root : {ROOT}")
    print(f"Python          : {sys.version.split()[0]} ({sys.executable})")
    node_exe = shutil.which("node")
    if node_exe:
        node_ver = subprocess.run([node_exe, "--version"], capture_output=True, text=True).stdout.strip()
        print(f"Node.js         : {node_ver} ({node_exe})")
    else:
        print("Node.js         : NOT FOUND (required for visual_tracking_smoke.mjs)")

    print("\nPython Packages:")
    for mod, role in [
        ("serial", "Required for ESP32 USB serial link (pyserial)"),
        ("openpyxl", "Required for live Excel telemetry logging"),
        ("pygame", "Optional for terminal Gamepad dashboard"),
        ("cv2", "Optional for terminal OpenCV vision tracking"),
    ]:
        installed = importlib.util.find_spec(mod) is not None
        status = "OK" if installed else "missing"
        print(f"  - {mod:<10} [{status}]  {role}")

    if importlib.util.find_spec("serial") is not None:
        from serial.tools import list_ports

        ports = list(list_ports.comports())
        print(f"\nDetected Serial Ports ({len(ports)}):")
        if not ports:
            print("  (none detected)")
        for port in ports:
            print(f"  - {port.device}: {port.description}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="Unified SwarmAuth launcher (web dashboard, terminal dashboard, tests, diagnostics).",
    )
    sub = parser.add_subparsers(dest="command")

    web_p = sub.add_parser("web", help="Launch localhost web dashboard (default)")
    web_p.add_argument("--port", default=None, help="Ground bridge serial port (e.g., COM7)")
    web_p.add_argument("--demo", action="store_true", help="Run built-in 4-node simulator without hardware")
    web_p.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1)")
    web_p.add_argument("--http-port", type=int, default=8765, help="HTTP port (default: 8765)")
    web_p.add_argument("--baud", type=int, default=115200, help="Serial baud rate (default: 115200)")
    web_p.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    web_p.add_argument("--no-excel", action="store_true", help="Disable live Excel logging")
    web_p.add_argument("--excel-log", type=Path, default=None, help="Custom .xlsx log path")

    sub.add_parser("terminal", help="Launch terminal + OpenCV/Gamepad dashboard")
    sub.add_parser("test", help="Run all automated Python and Node.js smoke tests")
    sub.add_parser("check", help="Check Python/Node environment, packages, and COM ports")
    return parser


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw or (raw[0] not in SUBCOMMANDS and raw[0] not in ("-h", "--help")):
        raw = ["web", *raw]

    parser = build_parser()
    if raw[0] == "terminal":
        return run_terminal(raw[1:])

    args = parser.parse_args(raw)
    if args.command == "web":
        return run_web(args)
    if args.command == "test":
        return run_tests()
    if args.command == "check":
        return run_check()
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
