# SwarmAuth Complete Engineering & Firmware Guide

This single reference manual consolidates the full system architecture, user testbed hardware, electrical schematics, firmware internals, cryptographic protocol, dashboard operation, and oral-defense walkthrough for the **SwarmAuth ESP-NOW Micro-UAV Swarm**.

> [!CAUTION]
> **Bench & Flight Safety:** Remove all propellers before flashing firmware, opening serial diagnostics, testing authentication, verifying motor spin direction, or changing PID/mixer constants. [`firmware/common/swarmauth_config.h`](../firmware/common/swarmauth_config.h) defaults `#define QC_ENABLE_MOTORS 0` for safe bench-only crypto tests; set it to `1` only after verifying every motor direction and propeller orientation.

---

## Table of Contents

1. [System Objective & End-to-End Functional Flow](#1-system-objective--end-to-end-functional-flow)
2. [Complete User Testbed Hardware](#2-complete-user-testbed-hardware)
3. [Electrical Schematics, Wiring & Physical Orientation](#3-electrical-schematics-wiring--physical-orientation)
4. [Timing & Deterministic Single-Core Design](#4-timing--deterministic-single-core-design)
5. [Flight Control, Sensors & Safe Landing (`quad_control.h`)](#5-flight-control-sensors--safe-landing-quad_controlh)
6. [Zero-Trust Cryptographic Protocol (`swarmauth_common.h`)](#6-zero-trust-cryptographic-protocol-swarmauth_commonh)
7. [Leader Election & Automated Failover](#7-leader-election--automated-failover)
8. [Board-by-Board Firmware Responsibility Map](#8-board-by-board-firmware-responsibility-map)
9. [Dashboard, Gamepad Controls, Visual Hold & Live Excel Logger](#9-dashboard-gamepad-controls-visual-hold--live-excel-logging)
10. [Build, Flash, Run & Test Workflow](#10-build-flash-run--test-workflow)
11. [Live Demonstration Sequence](#11-live-demonstration-sequence)
12. [Troubleshooting, Constants Reference & Oral-Defense Q&A](#12-troubleshooting-constants-reference--oral-defense-qa)

---

## 1. System Objective & End-to-End Functional Flow

SwarmAuth demonstrates lightweight, zero-trust authenticated communication for resource-constrained micro-UAVs while preserving a deterministic `250 Hz` (`4000 µs`) flight-control loop on a single-core ESP32-C3.

### End-to-End Signal & Trust Path

```text
[Operator Inputs]
  • Gamepad Controller (Gamepad API)
  • Keyboard / Web Sliders
  • Laptop Webcam (Visual System Hold)
        │
        ▼
[Laptop Python Backend — run.py / dashboard/web_dashboard.py]
  • Per-target state & watchdog (50 Hz command refresh, 500 ms browser heartbeat)
  • Server-Sent Events (SSE) to browser + background Excel logger (Drone_Live_Data.xlsx)
        │  USB Serial @ 115200 baud (newline-delimited JSON + text commands)
        ▼
[Node 1: USB Ground Bridge — firmware/ground_bridge/ground_bridge.ino]
  ├──► K_GL (GROUND_PSK) over ESP-NOW Ch 6 ──► [Node 2: Primary Leader UAV — ESP32-C3]
  │                                                   │
  │                                                   ├──► Own 250 Hz PID -> LEDC PWM -> Motors
  │                                                   └──► K_LF (PAIR_PSK) ──► [Node 3: Follower UAV — ESP32-C3]
  │                                                                                └──► Own 250 Hz PID -> Motors
  └──► ATTACK_CONTROL_PSK over ESP-NOW Ch 6 ──► [Node 4: Malicious Attacker — ESP32]
                                                      └──► Sends spoof / bad HMAC / replay / burst -> Rejected & Logged
```

### How Everything Functions Together

1. **Operator Control:** The operator drives the system from the browser dashboard (`http://127.0.0.1:8765/`) using a **Gamepad** controller, keyboard shortcuts, sliders, or **Visual System Hold** (laptop webcam tracking color markers).
2. **USB Bridge:** The Python backend (`dashboard/web_dashboard.py`) streams `50 Hz` command frames over USB serial (`115200` baud) to the **Ground Bridge** ESP32.
3. **Zero-Trust Hop 1 (`K_GL`):** Ground Bridge authenticates the active **Leader UAV** using a 4-step mutual nonce handshake (`GROUND_PSK`) and signs every command with a 16-byte truncated HMAC-SHA256 tag and monotonic counter.
4. **Zero-Trust Hop 2 (`K_LF`):** The Leader validates the command, drives its own four motors, and forwards Follower commands over a separate authenticated session (`PAIR_PSK` → `K_LF`) to the **Follower UAV**, relaying verified Follower telemetry back to the laptop.
5. **Live Attack Injection:** The **Malicious Node** receives demo triggers from the Ground Bridge over an isolated `ATTACK_CONTROL_PSK` key (which grants zero flight trust) and injects bad-HMAC, replay, fake-auth, and burst packets so rejections are immediately visible on the dashboard.
6. **Failover & Safe Landing:** If the primary Leader disappears, the Follower promotes itself via `BACKUP_GROUND_PSK` (`SA_HELLO_FLAG_ELECTION`). If the browser or radio link drops while armed, the onboard link-loss handler levels the craft, descends with ToF floor confirmation (or blind throttle taper), and disarms safely.

---

## 2. Complete User Testbed Hardware

### 2.1 Per Flying UAV (Leader & Follower)

| Component | Qty | Specification & Role in Testbed |
| :--- | :---: | :--- |
| **ESP32-C3 Super Mini** | 1 | Single-core 32-bit RISC-V MCU @ `160 MHz`; runs `250 Hz` flight loop, hardware SHA-256, and ESP-NOW Ch 6 radio |
| **MPU-6050 6-Axis IMU** | 1 | 3-axis gyroscope + 3-axis accelerometer over `400 kHz` I2C (`0x68`); `INT` on `GPIO7` |
| **VL53L0X Laser ToF** | 1 | `940 nm` infrared rangefinder over I2C (`0x29`) up to `2.0 m` for altitude hold & soft landing |
| **8×20 mm Coreless Motors** | 4 | Brushed DC propulsion actuators (`2× CW`, `2× CCW`) |
| **55 mm Propellers** | 4 | Matched `CW` / `CCW` blades oriented for upward thrust |
| **SI2302 N-Channel MOSFETs** | 4 | Low-side solid-state PWM switches driven by `GPIO0`, `GPIO1`, `GPIO3`, `GPIO10` |
| **1N4148 Flyback Diodes** | 4 | Fast-recovery clamp diodes across each motor coil; clamps `>40 V` inductive kickback to `4.9 V` |
| **10 kΩ Gate Pulldown Resistors** | 4 | Pulls each MOSFET gate to `GND` so motors stay off during MCU boot/reset |
| **470 µF 16V Low-ESR Capacitor** | 1 | Bulk rail decoupling across `3.3V`/`GND` to buffer `20 A` LiPo throttle surges |
| **1S 3.7V 800 mAh 25C LiPo** | 1 | High-discharge flight battery (`3.7 V – 4.2 V`) |
| **2-Pos SPDT Switch + 1N5819 + TP4056** | 1 ea | Single-port charging/flight isolation using the ESP32-C3 onboard USB Type-C port |
| **3D-Printed PLA Frame** | 1 | Custom lightweight unibody (`~8–9 g`) with M2 standoffs and `24 mm` vertical stack isolation |

### 2.2 Ground, Attacker & Operator Test Equipment

| Equipment | Role in Live Testbed |
| :--- | :--- |
| **USB Ground Bridge ESP32** | 4th ESP32 board plugged into laptop via USB data cable (`115200` baud); relays commands & JSON telemetry |
| **Malicious Attacker ESP32** | Non-flying security node fitted with `MPU-6050` + `VL53L0X` (no motor PWM); launches live attack demos |
| **Gamepad Controller** | Primary wireless/USB XInput flight & attack-trigger controller via browser Gamepad API |
| **Laptop Webcam (`getUserMedia`)** | Optical marker tracker for **Visual System Hold** X/Y position stabilization |
| **Laptop Workstation** | Runs `python run.py` (`dashboard/web_dashboard.py`), browser UI, and `Drone_Live_Data.xlsx` logger |

### 2.3 Provisioned Board Identities (STA MAC Allowlist)

| Board | Protocol Role | Configured STA MAC |
| :--- | :--- | :--- |
| **Ground Bridge** | `SA_ROLE_GROUND` (`0`) | `02:00:00:00:00:01` |
| **Primary Leader** | `SA_ROLE_LEADER` (`1`) | `02:00:00:00:00:02` |
| **Follower UAV** | `SA_ROLE_FOLLOWER` (`2`) | `02:00:00:00:00:03` |
| **Malicious Node** | `SA_ROLE_ATTACKER` (`9`) | `02:00:00:00:00:04` |

---

## 3. Electrical Schematics, Wiring & Physical Orientation

### 3.1 Modular 4-Tier Avionics Stack & Single-Port Power Routing

<div align="center">
  <img src="assets/fig1_avionics_stack_dark.svg" alt="Modular 4-Tier Avionics Stack and Power Routing" width="100%"/>
</div>

- **Unified Onboard USB Type-C Port:** Charging and flashing use the **ESP32-C3 Super Mini's onboard Type-C port** (no external chassis charging jack). The **2-position SPDT slide switch** toggles between **Flight** (LiPo feeds flight rail) and **Charge** (USB `5V VBUS` feeds the `TP4056` `1A` CC/CV charger into `B+`/`B-`), while the **1N5819 Schottky diode** blocks USB `5V` back-feed.
- **3.3 V Power Safety:** A fully charged 1S LiPo reaches `4.2 V`. Never wire `4.2 V` directly to an ESP32-C3 `3V3` pin; use a regulated `3.3 V` rail for logic/sensors while powering motors directly from the battery rail through the MOSFETs. Keep all grounds common (`Star Ground`).

### 3.2 Low-Side MOSFET Drive & Flyback Clamping Oscilloscope Proof

<div align="center">
  <img src="assets/fig3_motor_driver_scope_dark.svg" alt="Low-Side Propulsion Driver and Flyback Clamping Oscilloscope Trace" width="100%"/>
</div>

```text
+V_BAT (3.7V–4.2V) ────┬───────────────┐
                       │               │
                 [Motor +]       [1N4148 Cathode]
                 [820 DC ]       [1N4148 Anode  ]
                 [Motor -]             │
                       ├───────────────┘
                       ▼
                   [Drain (D)]
  GPIO PWM ──┬───► [Gate  (G)]  SI2302 N-Channel MOSFET
             │     [Source(S)]
          [10 kΩ]      │
             │         │
  GND (0V) ──┴─────────┴──► Common Star Ground
```

### 3.3 Shared I2C Bus & Quad-X Motor Orientation

| Signal | ESP32-C3 Pin | MPU-6050 (`0x68`) | VL53L0X (`0x29`) |
| :--- | :---: | :--- | :--- |
| **SDA** | `GPIO4` | `SDA` | `SDA` |
| **SCL** | `GPIO5` | `SCL` | `SCL` |
| **VCC / GND** | `3.3 V` / `GND` | `VCC` / `GND` (`AD0 -> GND`) | `VIN` / `GND` |
| **Data Ready** | `GPIO7` | `INT` | — |

Top-down Quad-X orientation (ESP32-C3 USB-C port facing **Front / Nose**, MPU-6050 X-axis arrow pointing forward):

```text
           FRONT / USB-C
   GPIO0 FL (CCW)   GPIO1 FR (CW)
           \         /
            [  MPU  ]
           /         \
   GPIO3 RL (CW)    GPIO10 RR (CCW)
              REAR
```

- **Attitude Sign Conventions:** Tilt right = `+roll`, tilt left = `-roll`, nose down = `+pitch`, nose up = `-pitch`, yaw command = rate target.

---

## 4. Timing & Deterministic Single-Core Design

Because the ESP32-C3 is single-core, Wi-Fi/ESP-NOW callbacks and sensor/motor math cannot contend:

- **Flight Loop (`250 Hz` / `4000 µs`):** Runs on an isochronous microsecond schedule (`micros()`).
- **Zero-Work Callbacks:** `onEspNowRecv()` only copies valid-length packets (`<= 250 B`) into a fixed **32-slot lock-free ring buffer** (`SA_RX_QUEUE_CAPACITY = 32`).
- **Bounded RX Budget (`1200 µs`):** Each main-loop iteration drains queued packets within `SA_RX_QUEUE_CAPACITY` / `SA_RX_SERVICE_BUDGET_US = 1200 µs` so radio bursts cannot starve attitude PID.
- **Rates:** Commands refresh at `50 Hz` (`20 ms`); telemetry returns at `10 Hz` (`100 ms`); Leader beacons transmit at `1 Hz` (`1000 ms`).

---

## 5. Flight Control, Sensors & Safe Landing (`quad_control.h`)

- **3-Second Startup Calibration:** On boot, every flight board holds motors off for `QC_GYRO_CAL_DURATION_MS = 3000 ms` to zero gyro bias and establish the level gravity reference (`Ground-Link` shows `Waiting` during this window).
- **Attitude & Control:** Complementary filter blends `MPU-6050` gyro rates with accelerometer gravity; PI + rate-damping loop drives the 4-channel Quad-X mixer with 10-bit `LEDC` PWM (`0–1023`) and slew-rate limiting.
- **Altitude Hold (`VL53L0X`):** Optional `Z`-axis PID adjusts base hover thrust using `940 nm` ToF distance (`status 0 = Range OK`, `252 = Holding last range`).
- **Link-Loss Safe Landing:** If authenticated commands stop for `SA_COMMAND_TIMEOUT_MS = 1200 ms` (starting controlled descent `80 ms` earlier), the aircraft levels roll/pitch, lowers the ToF altitude target until floor confirmation, and disarms (or executes a slower blind throttle taper if ToF is unavailable).

---

## 6. Zero-Trust Cryptographic Protocol (`swarmauth_common.h`)

<div align="center">
  <img src="assets/fig2_crypto_protocol_dark.svg" alt="Zero-Trust Cryptographic Protocol and Mutual Handshake" width="100%"/>
</div>

### 6.1 Packet Format & Types

Every frame starts with `SaHeader` (`magic = 0x5341 "SA"`, `version = 1`, `type`, `seq`, `session`, `counter`, `fromRole`, `flags`) and carries a **16-byte truncated HMAC-SHA256 tag**:

| Type ID | Name | Nominal Size | Purpose |
| :---: | :--- | :---: | :--- |
| `1` | `SA_PKT_HELLO` | `50 B` | Leader / candidate initiates challenge with 128-bit nonce |
| `2` | `SA_PKT_AUTH_REPLY` | `66 B` | Responder verifies tag, echoes nonce + adds own 128-bit nonce |
| `3` | `SA_PKT_SESSION` | `66 B` | Initiator assigns random `sessionId` and confirms derived key |
| `4` | `SA_PKT_COMMAND` | `50 B` | Signed flight / attack command (`counter++`) |
| `5` | `SA_PKT_TELEMETRY` | `66 B` | Signed MPU, ToF, PWM, and auth status (`10 Hz`) |
| `6` | `SA_PKT_REJECT` | `46 B` | Signed rejection report for live dashboard evidence |
| `7` | `SA_PKT_BEACON` | `60 B` | Periodic Leader presence & election heartbeat |

### 6.2 Key Separation & Rejection Codes

- **Pairwise Keys:** `GROUND_PSK` (`K_GL`), `PAIR_PSK` (`K_LF`), `BACKUP_GROUND_PSK` (election failover), `ATTACK_CONTROL_PSK` (demo triggers only), and `WRONG_PSK` (Malicious board intentional failures).
- **Session KDF:** `K_session = HMAC-SHA256(PSK, nonceA || nonceB || macA || macB || sessionId)`.
- **Rejection Codes:** `1 UNKNOWN_PEER`, `2 BAD_HEADER`, `3 BAD_TAG`, `4 BAD_SESSION`, `5 REPLAY`, `6 NOT_AUTHENTICATED`, `7 BAD_LENGTH`.

---

## 7. Leader Election & Automated Failover

If the primary Leader loses power or radio link, the Follower transmits `SA_PKT_HELLO` with `SA_HELLO_FLAG_ELECTION (0x01)`. The Ground Bridge verifies the Follower's allowlisted MAC and `BACKUP_GROUND_PSK`, establishes a direct failover session (`Elected Leader`), and keeps Target `0` responsive while marking Target `1` unavailable until the primary Leader recovers.

---

## 8. Board-by-Board Firmware Responsibility Map

| File | Board | Core Responsibilities |
| :--- | :--- | :--- |
| [`firmware/common/swarmauth_config.h`](../firmware/common/swarmauth_config.h) | Shared (all 4) | Single-place board MAC allowlist, 256-bit PSKs, and `QC_ENABLE_MOTORS` safety toggle |
| [`firmware/common/swarmauth_common.h`](../firmware/common/swarmauth_common.h) | Shared (all 4) | Packet structs, constant-time HMAC-SHA256, KDF, Ch 6 ESP-NOW init, 32-slot RX queue |
| [`firmware/common/quad_control.h`](../firmware/common/quad_control.h) | Leader & Follower | MPU6050 calibration/filter, VL53L0X, PID, Quad-X mixer, LEDC PWM |
| [`firmware/ground_bridge/ground_bridge.ino`](../firmware/ground_bridge/ground_bridge.ino) | Ground Bridge | USB JSON/text parser, `K_GL` auth, command scheduler, election, attack triggers |
| [`firmware/leader_drone/leader_drone.ino`](../firmware/leader_drone/leader_drone.ino) | Primary Leader | Flight control, `K_GL` + `K_LF` relay, rejection reporting |
| [`firmware/follower_drone/follower_drone.ino`](../firmware/follower_drone/follower_drone.ino) | Follower UAV | Authenticated-only flight, telemetry, safe landing, election candidate |
| [`firmware/malicious_node/malicious_node.ino`](../firmware/malicious_node/malicious_node.ino) | Malicious Node | Controlled `badtag` / `fakeauth` / `replay` / `burst` injector + MPU/ToF telemetry |
| [`firmware/macfinder/macfinder.ino`](../firmware/macfinder/macfinder.ino) | Utility | Prints a board's Wi-Fi STA MAC address over `115200` serial |

---

## 9. Dashboard, Gamepad Controls, Visual Hold & Live Excel Logging

- **Web Control Center (`run.py` / `dashboard/web_dashboard.py`):** Auto-scans USB COM ports (or runs without hardware via `python run.py --demo`), pushes live SSE updates (`snapshot`, `telemetry`, `links`, `protocol`, `event`, `commandState`) to `dashboard/web/`, renders a 10-second rolling **Live Flight Plot** (Roll, Pitch, Altitude), and enforces a `500 ms` browser heartbeat (`1.5 s` server watchdog disarms on tab close).
- **Gamepad Mapping (`18%` deadzone + dominant-axis filter):** Left Stick Y/X = throttle/yaw, Right Stick X/Y = roll/pitch, D-Pad Up/Down = altitude target, `A` = `auth`, `B` = `replay`, `X` = `attack badtag`, `Y` = `attack fakeauth`, `LB` = `attack burst`, `RB` = `attack stop`, `Start` = `arm`, `Back` = `toggle_arm`.
- **Visual System Hold:** Uses browser `getUserMedia` to track bright green markers in registration order (`Leader` → `Follower`), computing smoothed X/Y roll/pitch corrections with `Reverse X` / `Reverse Y` axis toggles.
- **Live Excel Logger (`dashboard/live_excel_logger.py`):** Writes `Drone_Live_Data.xlsx` (`Sensor & PWM Data`, `Authentication Log`, `Protocol Log`, `Summary`) once per second without adding ESP-NOW traffic (pass `--no-excel` to disable).

---

## 10. Build, Flash, Run & Test Workflow

1. **Arduino IDE Setup:** Install **ESP32 by Espressif** (`3.3.x`, tested on `3.3.11`) and **`Adafruit_VL53L0X`**. Select `ESP32C3 Dev Module` for C3 boards (`115200` baud).
2. **Verify MACs & Flash:** Run `firmware/macfinder/macfinder.ino` if replacing boards, update MAC arrays in `firmware/common/swarmauth_config.h`, then flash `ground_bridge`, `leader_drone`, `follower_drone`, and `malicious_node`.
3. **Install Python Dependencies & Check Environment:**
   ```bash
   python -m pip install -r requirements.txt
   python run.py check
   ```
4. **Launch Dashboard:**
   ```bash
   python run.py            # Auto-connects serial & opens http://127.0.0.1:8765/
   python run.py --port COM7 --no-excel
   python run.py terminal --port COM7
   ```
5. **Run Automated Smoke Tests:**
   ```bash
   python run.py test
   ```

---

## 11. Live Demonstration Sequence

1. Remove propellers (or tether the frame) and power Ground, Leader, Follower, and Malicious boards.
2. Run `python run.py`; wait ~3 s for stationary MPU calibration.
3. Press **A Reauthenticate** → confirm `Follower auth = Authenticated`, live `K_GL` & `K_LF` RTT latency, and steady `10 Hz` telemetry.
4. Select **3 Malicious** and press **X Bad HMAC** (`BAD_HMAC_TAG`), **B Replay** (`REPLAY_COUNTER`), **Y Fake Auth**, and **LB Burst** → **RB Stop**.
5. Power off the Leader board to demonstrate **automated Follower promotion** (`Elected Leader`).

---

## 12. Troubleshooting, Constants Reference & Oral-Defense Q&A

- **Stuck in `Waiting` right after boot:** Normal 3 s stationary MPU calibration (`QC_GYRO_CAL_DURATION_MS = 3000`). Keep the drone flat and still.
- **Resets right at liftoff:** Voltage sag or switch contact resistance under motor surge — verify 1S 25C LiPo charge, `470 µF` bulk cap, common ground, and regulator headroom.
- **Excel file locked on Windows:** Close `Drone_Live_Data.xlsx` in Excel during live capture or launch with `python run.py --no-excel`.
- **Why hardware SHA-256 instead of TLS/WPA2?** WPA2 only secures the Wi-Fi link, not per-command authorization or replay; TLS handshakes add jitter that destabilizes a `250 Hz` single-core flight loop. Hardware HMAC-SHA256 verifies each frame in `<15 µs` (`<0.4%` CPU).
- **Honest Prototype Scope:** Provides mutual authentication, integrity, replay resistance, MAC/role access control, and failover. Payload confidentiality (AES-CCM) and ECC key enrollment are left for future work.
