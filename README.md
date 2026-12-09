<div align="center">

![SwarmAuth Banner](docs/assets/swarmauth_banner.svg)

<p>
  <img src="https://img.shields.io/badge/Platform-ESP32--C3%20RISC--V%20%40%20160MHz-0ea5e9?style=for-the-badge&logo=espressif&logoColor=white" alt="ESP32-C3"/>
  <img src="https://img.shields.io/badge/Protocol-ESP--NOW%20Zero--Trust-10b981?style=for-the-badge" alt="ESP-NOW Zero-Trust"/>
  <img src="https://img.shields.io/badge/Flight%20Loop-250%20Hz%20Deterministic-6366f1?style=for-the-badge" alt="250 Hz Flight Loop"/>
  <img src="https://img.shields.io/badge/Crypto%20Verify-%3C15%20%C2%B5s%20HMAC--SHA256-a855f7?style=for-the-badge" alt="Hardware HMAC"/>
  <a href="https://github.com/SeifAlmaaytah/SwarmAuth/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/SeifAlmaaytah/SwarmAuth/ci.yml?style=for-the-badge&label=CI%20Build%20%26%20Tests" alt="CI Status"/></a>
  <img src="https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge" alt="MIT License"/>
</p>

<p>
  <a href="#-overview--verified-performance">Overview</a> •
  <a href="#-live-control--security-dashboard">Dashboard</a> •
  <a href="#-user-testbed-hardware--schematics">Hardware &amp; Schematics</a> •
  <a href="#-system-topology--cryptographic-protocol">Protocol</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-documentation-hub">Docs &amp; PDFs</a>
</p>

</div>

---

## 🎯 Overview & Verified Performance

Micro-UAV swarms are vulnerable to **wireless packet injection, MAC impersonation, and replay attacks** because conventional cryptographic suites (TLS/RSA) introduce unpredictable CPU jitter that destabilizes high-speed attitude control loops.

**SwarmAuth** solves this by pairing a **deterministic 250 Hz cooperative flight controller** on the single-core ESP32-C3 with **sub-15 µs hardware-accelerated HMAC-SHA256 authentication** over ESP-NOW. The repository implements a complete **4-node physical testbed** (Ground Bridge, Leader UAV, Follower UAV, and live Malicious Attacker node) controlled by a real-time mission-control web dashboard, a **Gamepad** controller, optional **Visual System Hold**, and automated leader failover.

| Benchmark | Measured Result | Engineering Significance |
| :--- | :--- | :--- |
| **Flight Control Loop** | `250 Hz` (`4000 µs` cycle) | Zero-jitter attitude stabilization on single-core RISC-V |
| **Hardware Crypto Verify** | `< 15 µs` (`< 0.4%` CPU) | On-chip mbedTLS SHA-256 HMAC validation per packet |
| **MOSFET Flyback Clamp** | `4.9 V` peak (from `> 40 V`) | `1N4148` fast-recovery diodes protect `SI2302` N-FET switches |
| **Power Rail Decoupling** | `470 µF` low-ESR bulk cap | Buffers `20 A` 1S LiPo throttle surges against MCU brownouts |
| **Physical Attack Testbed** | `4` live ESP32/C3 nodes | Demonstrates `BAD_HMAC_TAG`, `REPLAY_COUNTER`, fake auth &amp; burst defense |
| **Swarm Continuity** | Automatic failover | `BACKUP_GROUND_PSK` promotes Follower if primary Leader drops |

---

## 🖥️ Live Control & Security Dashboard

Launchable in one command (`python run.py`), the localhost control center (`dashboard/web_dashboard.py`) connects to the USB Ground Bridge over `115200` baud serial and streams live telemetry, per-link RTT latency, motor PWM bars, and rejected-attack evidence via Server-Sent Events (SSE).

<div align="center">
  <img src="docs/assets/dashboard_preview_v2.png" alt="SwarmAuth Control Dashboard Preview" width="100%"/>
</div>

- **Hardware-Free Interactive Simulator (`--demo`):** Run `python run.py --demo` to simulate all 4 ESP32 nodes, live `K_GL`/`K_LF` handshakes, `10 Hz` telemetry, and attack blocking in your browser without hardware.
- **Live Flight Plot &amp; Telemetry:** Real-time 10-second rolling waveform for Roll, Pitch, and ToF Altitude alongside motor PWM bars and per-link RTT latency.
- **One-Click Live Attack Suite:** Trigger `B Replay`, `X Bad HMAC`, `Y Fake Auth`, and `LB Burst` directly on the Malicious node while observing real-time rejection codes.
- **Multi-Modal Flight Control:** Supports browser sliders, keyboard shortcuts, **Gamepad** XInput controllers, optional **Visual System Hold**, and **VL53L0X ToF Altitude Hold**.
- **Audit Logging:** Records timestamped `Sensor & PWM Data`, `Authentication Log`, and `Protocol Log` sheets into `Drone_Live_Data.xlsx` without adding ESP-NOW airtime.

---

## 🔧 User Testbed Hardware & Schematics

### Complete 4-Board + Operator Testbed

- **2× Flying Micro-UAVs (Leader &amp; Follower):** `ESP32-C3 Super Mini` (`160 MHz` RISC-V) + `MPU-6050` 6-axis IMU + `VL53L0X` ToF laser rangefinder + `4× 8×20 mm` brushed coreless motors + `4× 55 mm` CW/CCW props + `4× SI2302` N-FETs + `4× 1N4148` flyback diodes + `4× 10 kΩ` gate pulldowns + `470 µF` bulk cap + `1S 800 mAh 25C` LiPo + `SPDT` switch / `1N5819` / `TP4056` + `3D-printed PLA` unibody frame.
- **1× USB Ground Bridge (`ESP32`):** Plugs into the laptop via USB (`115200` baud) to bridge dashboard commands and JSON telemetry onto ESP-NOW Channel 6.
- **1× Malicious Attacker Node (`ESP32`):** Non-flying security demo board with `MPU-6050` + `VL53L0X` (no motor PWM) used to inject live spoof, bad-HMAC, replay, and burst attacks.
- **Operator Peripherals:** **Gamepad** controller (browser Gamepad API) + **Laptop Webcam** (`getUserMedia`) for Visual System Hold.

<div align="center">
  <img src="docs/assets/fig1_avionics_stack_dark.svg" alt="Modular 4-Tier Avionics Stack and Power Routing Architecture" width="100%"/>
</div>

<div align="center">
  <img src="docs/assets/fig3_motor_driver_scope_dark.svg" alt="Low-Side Propulsion Driver and Flyback Clamping Oscilloscope Trace" width="100%"/>
</div>

### How the Hardware Functions Together

1. **Single-Port Power &amp; Charging:** The **ESP32-C3 onboard USB Type-C port** handles both firmware flashing and system charging. A **2-position SPDT switch** isolates the flight rail during charging via the `TP4056` (`1A` CC/CV), while a **`1N5819` Schottky diode** prevents USB `5V` back-feed.
2. **Low-Side Propulsion Stage:** Each motor connects between `+V_BAT` and a **`SI2302` N-FET** drain (`GPIO0`, `GPIO1`, `GPIO3`, `GPIO10`). `10 kΩ` gate pulldowns hold motors off during boot, **`1N4148` diodes** clamp inductive spikes from `>40 V` down to `4.9 V`, and the **`470 µF` capacitor** buffers `20 A` throttle surges.
3. **Shared I2C &amp; Quad-X Mixer:** `MPU-6050` (`0x68`, `INT` on `GPIO7`) and `VL53L0X` (`0x29`) share `GPIO4` (`SDA`) and `GPIO5` (`SCL`) at `400 kHz`.

```text
   LOW-SIDE MOTOR STAGE (x4)                  QUAD-X TOP VIEW (USB-C = FRONT)
   +V_BAT ──┬───────────┐
         [Motor]   [1N4148]                     GPIO0 FL (CCW)   GPIO1 FR (CW)
            ├───────────┘                               \         /
            ▼ (D)                                        [  MPU  ]
   GPIO ─┬─[G] SI2302                                   /         \
       [10kΩ] (S)                               GPIO3 RL (CW)    GPIO10 RR (CCW)
   GND ──┴─────┴──► Common Star Ground
```

> [!CAUTION]
> **Bench &amp; Power Safety**
> - **Motors Disabled by Default:** `firmware/common/swarmauth_config.h` ships with `#define QC_ENABLE_MOTORS 0` for safe props-off cryptographic testing. Remove all propellers before setting it to `1` or testing motor spin direction.
> - **3.3 V Regulation:** Never feed an unregulated `4.2 V` 1S LiPo directly into an ESP32-C3 `3V3` pin; keep all logic, sensor, battery, and MOSFET grounds common.
> - **Single-File Board Config:** All MAC addresses and demo PSKs live in [`firmware/common/swarmauth_config.h`](firmware/common/swarmauth_config.h) — replace the generic `02:00:00:00:00:0x` MACs and demo keys before physical deployment.

---

## 🔐 System Topology & Cryptographic Protocol

```mermaid
flowchart LR
    Laptop["💻 Web Dashboard<br/>(localhost:8765)"] -->|USB Serial 115200| Ground["🔌 Ground Bridge<br/>ESP32"]
    Ground -->|"K_GL (GROUND_PSK)<br/>ESP-NOW Ch 6"| Leader["🛸 Leader UAV<br/>ESP32-C3"]
    Leader -->|"K_LF (PAIR_PSK)<br/>ESP-NOW Ch 6"| Follower["🛸 Follower UAV<br/>ESP32-C3"]
    Ground -.->|"ATTACK_CONTROL_PSK<br/>Demo Triggers & Telemetry"| Malicious["⚠️ Malicious Node<br/>ESP32"]
    Malicious -.->|"Spoof / Replay / Tamper<br/>(Rejected)"| Leader
    Malicious -.->|"Spoof / Replay / Tamper<br/>(Rejected)"| Follower
    Ground -.->|"Failover Election<br/>(BACKUP_GROUND_PSK)"| Follower
```

<div align="center">
  <img src="docs/assets/fig2_crypto_protocol_dark.svg" alt="Zero-Trust Cryptographic Protocol and Mutual Handshake" width="100%"/>
</div>

### Key Separation & Live Attack Matrix

Each trust boundary uses an isolated 256-bit PSK (`GROUND_PSK`, `PAIR_PSK`, `BACKUP_GROUND_PSK`, `ATTACK_CONTROL_PSK`) to derive ephemeral session keys (`K_GL`, `K_LF`) via HMAC-SHA256 over two 128-bit nonces, both MAC addresses, and a random `SessionID`:

| Attack Mode | Trigger | Defense Verified | Telemetry Code Logged |
| :--- | :--- | :--- | :--- |
| **Tampered Tag** | `X Bad HMAC` | 16-byte truncated HMAC-SHA256 mismatch rejected | `BAD_HMAC_TAG` |
| **Replay Attack** | `B Replay` | Stale monotonic packet counter rejected | `REPLAY_COUNTER` |
| **Fake Auth / Spoof** | `Y Fake Auth` | Source MAC allowlist + role + `WRONG_PSK` check rejected | `UNKNOWN_PEER` / `BAD_TAG` |
| **Unauthorized Burst** | `LB Burst` | Bounded flood blocked without starving `250 Hz` flight loop | `NOT_AUTHENTICATED` |
| **Leader Loss** | Power off Leader | Follower authenticates via `BACKUP_GROUND_PSK` &amp; takes over | `ELECTION_ACTIVE` |

---

## 🚀 Quick Start

### 1. Try the Dashboard Without Hardware (`--demo`)
```bash
python -m pip install -r requirements.txt
python run.py --demo      # Launches 4-node hardware simulator & opens http://127.0.0.1:8765/
```

### 2. Flash the 4 ESP32 Boards (Arduino IDE)
1. Install **ESP32 by Espressif** (`3.3.x`, tested on `3.3.11`) and **`Adafruit_VL53L0X`** (`MPU-6050` uses raw I2C).
2. *(Optional)* Run [`firmware/macfinder/macfinder.ino`](firmware/macfinder/macfinder.ino) to read each board's STA MAC, then update [`firmware/common/swarmauth_config.h`](firmware/common/swarmauth_config.h) in one place.
3. Flash at `115200` baud (`ESP32C3 Dev Module` for C3 boards):
   - [`firmware/ground_bridge/ground_bridge.ino`](firmware/ground_bridge/ground_bridge.ino) — USB Ground Bridge
   - [`firmware/leader_drone/leader_drone.ino`](firmware/leader_drone/leader_drone.ino) — Primary Leader UAV
   - [`firmware/follower_drone/follower_drone.ino`](firmware/follower_drone/follower_drone.ino) — Follower UAV
   - [`firmware/malicious_node/malicious_node.ino`](firmware/malicious_node/malicious_node.ino) — Non-flying Attacker Node

### 3. Launch Live Dashboard &amp; Automated Tests
```bash
python run.py check       # Verify Python, Node.js, packages, and detected COM ports
python run.py             # Auto-connect Ground Bridge & open http://127.0.0.1:8765/
python run.py --port COM7 --no-excel
python run.py test        # Run all Python & Node.js smoke tests
```

<details>
<summary><strong>🎮 Gamepad Mapping, Keyboard Shortcuts &amp; Live Demo Script</strong></summary>

#### Gamepad / XInput Mapping (18% deadzone + dominant-axis filter)
| Input | Action |
| :--- | :--- |
| Left Stick Y / X | Throttle ramp / Yaw |
| Right Stick X / Y | Roll / Pitch |
| D-Pad Up / Down | Altitude target (`cm`) |
| `A` / `Start` / `Back` | Authenticate / Arm / Toggle Arm-Disarm |
| `B` / `X` / `Y` | Replay Attack / Bad HMAC Tag / Fake Auth |
| `LB` / `RB` | Start Unauthorized Burst / Stop Burst |

#### Keyboard Shortcuts
`a` authenticate · `m` arm · `space` disarm · `r` replay · `x` bad HMAC · `y` fake auth · `b` burst · `n` stop burst · `u`/`j` throttle · `+`/`-` altitude · `v` vision hold · `q` quit &amp; disarm

#### Live Classroom Demo Sequence
1. Remove props or tether the frame; power Ground, Leader, Follower, and Malicious boards.
2. Run `python run.py` and wait ~3 s for stationary MPU calibration.
3. Press **A Reauthenticate** and confirm `Follower auth = Authenticated`, live `K_GL`/`K_LF` RTT latency, and steady `10 Hz` telemetry.
4. Select **3 Malicious** and trigger **X Bad HMAC** (`BAD_HMAC_TAG`), **B Replay** (`REPLAY_COUNTER`), **Y Fake Auth**, and **LB Burst** → **RB Stop**.
5. Power off Leader to demonstrate **automated Follower promotion** via `BACKUP_GROUND_PSK`.

</details>

---

## 📂 Repository Structure & Documentation Hub

```text
.
├── run.py                       # Unified CLI launcher (web, terminal, test, check)
├── firmware/
│   ├── common/                  # swarmauth_config.h (MACs/PSKs), swarmauth_common.h, quad_control.h
│   ├── ground_bridge/           # USB-to-ESP-NOW coordinator sketch
│   ├── leader_drone/            # Primary Leader UAV & Follower authenticator
│   ├── follower_drone/          # Authenticated Follower & election backup leader
│   ├── malicious_node/          # Live attack injector & telemetry node
│   └── macfinder/               # One-shot STA MAC discovery utility
├── dashboard/
│   ├── web_dashboard.py         # Localhost HTTP/SSE server + serial auto-connect
│   ├── web/                     # Mission-control UI (index.html, styles.css, app.js)
│   ├── controller_dashboard.py  # Optional terminal + OpenCV marker dashboard
│   └── live_excel_logger.py     # Multi-sheet live Excel logger
├── tests/                       # Automated Python & Node.js smoke tests
├── docs/
│   ├── SWARMAUTH_GUIDE.md       # Single consolidated engineering, firmware & demo manual
│   ├── assets/                  # Hero banner, dashboard screenshot & vector SVG schematics
│   └── pdf/                     # Curated engineering publication PDFs
└── .github/workflows/ci.yml     # GitHub Actions CI running `python run.py test`
```

| Document | Focus |
| :--- | :--- |
| [`docs/SWARMAUTH_GUIDE.md`](docs/SWARMAUTH_GUIDE.md) | Complete consolidated engineering, wiring, firmware, protocol, dashboard &amp; oral-defense manual |
| [`SwarmAuth_Hardware_Summary.pdf`](docs/pdf/SwarmAuth_Hardware_Summary.pdf) | 2-page Aerospace Brief, 4-tier hardware stack, zero-trust handshake &amp; oscilloscope proof |

---

## 📄 License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.
