#pragma once

#include <Arduino.h>
#include <Wire.h>

#if __has_include(<Adafruit_VL53L0X.h>)
#include <Adafruit_VL53L0X.h>
#define QC_HAS_VL53L0X 1
#else
#include <Adafruit_VL53L0X.h>
#define QC_HAS_VL53L0X 1
#endif

#if __has_include(<esp_arduino_version.h>)
#include <esp_arduino_version.h>
#endif

// Set to 0 while proving authentication and sensor telemetry with props removed.
// Set to 1 only after testing each motor/prop direction safely.
#ifndef QC_ENABLE_MOTORS
#define QC_ENABLE_MOTORS 1
#endif

static const uint8_t QC_I2C_SDA = 4;
static const uint8_t QC_I2C_SCL = 5;
static const uint8_t QC_MPU_ADDR = 0x68;
static const uint8_t QC_MPU_INT_PIN = 7;
static const uint8_t QC_MPU_SAMPLE_DIVIDER = 3; // 1 kHz / (3 + 1) = 250 Hz
static const uint32_t QC_MPU_INTERRUPT_FALLBACK_US = 12000;
static const uint8_t QC_MPU_MAX_CONSECUTIVE_FAILURES = 4;
static const uint32_t QC_MPU_STALE_US = 30000;

// The ISR only records that fresh MPU data is ready. I2C reads stay in the
// flight loop, where they cannot interrupt motor output or PID math.
static volatile uint32_t qcMpuDataReadyCount = 0;
static void IRAM_ATTR qcMpuDataReadyIsr() {
  qcMpuDataReadyCount++;
}

// Motor layout (X-quad, viewed from above, front = USB-C side):
//   Index 0 = GPIO0  = front-left   CCW
//   Index 1 = GPIO1  = front-right  CW
//   Index 2 = GPIO3  = rear-left    CW
//   Index 3 = GPIO10 = rear-right   CCW
// Positive yaw target is counter-clockwise viewed from above. CW propellers
// create counter-clockwise body torque, so they add yawCorr; CCW propellers
// subtract it. This also makes measured yaw-rate feedback corrective.
static const uint8_t QC_MOTOR_PIN[4] = {0, 1, 3, 10};
static const uint8_t QC_MOTOR_CH[4] = {0, 1, 2, 3};
static const uint16_t QC_PWM_FREQ = 20000;
static const uint8_t QC_PWM_BITS = 10;
static const uint16_t QC_PWM_MAX = (1u << QC_PWM_BITS) - 1;
// SI2302 + 8x20 mm brushed motor profile. Dashboard 0..1000 maps linearly to
// the complete electrical range: 500 is 50% duty and 1000 is 1023/1023 duty.
static const uint16_t QC_MOTOR_MAX_DUTY = QC_PWM_MAX;
// Base-thrust trim in permille, interpolated from the two 2026-08-19 tests.
// {980,980,1000,1000} moved toward GPIO3; {980,940,1040,1000} reversed the
// movement toward GPIO1. Neutral-stick PWM placed the balance point 25.9% of
// the way between them, rounded to a conservative 1% diagonal correction.
// GPIO1/GPIO3 are both CW, so their combined yaw torque stays balanced. The
// sum of all four gains is unchanged, so this does not add collective throttle.
static const uint16_t QC_MOTOR_BASE_GAIN_PERMILLE[4] = {1020, 1010, 990, 980};
static const uint16_t QC_MOTOR_ACTIVE_THROTTLE = 20;
// At 250 Hz, a full dashboard jump reaches its target in about 0.34 s. Motor
// corrections may move faster so the PID can still catch attitude changes.
static const uint16_t QC_BASE_DUTY_RISE_STEP = 12;
static const uint16_t QC_BASE_DUTY_FALL_STEP = 18;
static const uint16_t QC_MOTOR_DUTY_RISE_STEP = 24;
static const uint16_t QC_MOTOR_DUTY_FALL_STEP = 32;
// Keep the quad still and level during this boot-time rate baseline.
static const uint32_t QC_GYRO_CAL_DURATION_MS = 3000;
static const uint16_t QC_GYRO_CAL_SAMPLE_PERIOD_MS = 4;
static const uint16_t QC_GYRO_CAL_MIN_SAMPLES = 500;
static const uint32_t QC_I2C_TIMEOUT_MS = 3;
static const uint8_t QC_TOF_I2C_ADDRESS = 0x29;
static const uint32_t QC_TOF_PERIOD_MS = 50;
static const uint32_t QC_TOF_POLL_PERIOD_MS = 15;
static const uint32_t QC_TOF_HOLD_LAST_MS = 300;
static const uint32_t QC_TOF_STALE_MS = 700;
static const uint32_t QC_TOF_RECOVERY_DELAY_MS = 1500;
static const uint32_t QC_TOF_RECOVERY_RETRY_MS = 5000;
static const uint8_t QC_TOF_MAX_IO_FAILURES = 3;
// Values 0..5 are the VL53L0X native range statuses. These values describe
// local transport/state failures without colliding with the sensor statuses.
static const uint8_t QC_TOF_STATUS_HELD = 252;
static const uint8_t QC_TOF_STATUS_STALE = 253;
static const uint8_t QC_TOF_STATUS_IO_ERROR = 254;
static const uint8_t QC_TOF_STATUS_NO_SAMPLE = 255;

static const float QC_ANGLE_KP = 5.8f;
static const float QC_ANGLE_KI = 0.95f;
static const float QC_RATE_DAMP_KD = 0.42f;
static const float QC_YAW_RATE_KP = 1.35f;
static const float QC_YAW_RATE_KI = 0.35f;
static const float QC_ALT_KP = 3.4f;
static const float QC_ALT_KI = 0.85f;
static const float QC_ALT_RATE_KD = 4.8f;
static const float QC_ANGLE_I_LIMIT = 150.0f;
static const float QC_YAW_I_LIMIT = 45.0f;
static const float QC_ALT_I_LIMIT = 75.0f;
// Integrate only around the controllable operating point. A drone held at a
// large angle on the bench cannot correct itself, so integrating that error
// would pin motors at a rail until disarm. Opposing error is still allowed to
// unwind an existing I-term.
static const float QC_ANGLE_I_ZONE_DEG = 12.0f;
static const float QC_YAW_I_ZONE_DPS = 25.0f;
static const float QC_ALT_I_ZONE_CM = 20.0f;
static const int QC_MAX_ANGLE_CORR = 210;
static const int QC_MAX_YAW_CORR = 150;
static const int QC_MAX_ALT_CORR = 165;
static const float QC_GYRO_LPF_ALPHA = 0.35f;
static const float QC_TOF_LPF_ALPHA = 0.45f;
// Static angle trim (degrees). Applied to the PID setpoint so the controller
// holds a slight bias to counteract persistent CG or thrust imbalances.
// Positive pitch trim = nose up.  Positive roll trim = right side down.
static const float QC_PITCH_TRIM_DEG = 2.0f;
static const float QC_ROLL_TRIM_DEG = 2.0f;
// Prevent the floor from preloading a diagonal PID correction during spool-up.
// ToF is the preferred liftoff detector. The timed fallback preserves manual
// flight if the range sample is temporarily unavailable.
static const int16_t QC_TAKEOFF_CLEARANCE_CM = 5;
static const uint32_t QC_TAKEOFF_CONFIRM_MS = 80;
static const uint16_t QC_TAKEOFF_FALLBACK_DUTY = 360;
static const uint32_t QC_TAKEOFF_FALLBACK_CONFIRM_MS = 500;
static const uint32_t QC_TAKEOFF_FALLBACK_INTEGRAL_DELAY_MS = 1200;
static const uint32_t QC_TAKEOFF_CORRECTION_RAMP_MS = 260;
// Roll/pitch/yaw P+D authority must be available before the frame leaves the
// floor. Strong 8x20 mm motors can expose a side-to-side thrust mismatch before
// ToF sees enough height change to declare liftoff. Only the I-terms are held
// at zero during this phase; instantaneous stabilization remains unrestricted.
static const float QC_GROUND_CORRECTION_SCALE = 1.0f;
static const int QC_GROUND_MAX_ANGLE_CORR = QC_MAX_ANGLE_CORR;
static const int QC_GROUND_MAX_YAW_CORR = QC_MAX_YAW_CORR;

struct QuadCommand {
  int16_t throttle = 0;
  int16_t rollDeg10 = 0;
  int16_t pitchDeg10 = 0;
  int16_t yawDeg10 = 0;
  int16_t altitudeCm = 80;
  bool armed = false;
  bool altitudeHold = false;
};

struct QuadTelemetry {
  int16_t rollDeg10 = 0;
  int16_t pitchDeg10 = 0;
  int16_t yawRateDeg10 = 0;
  int16_t altitudeCm = -1;
  uint16_t batteryMv = 0;
  uint16_t motorDuty[4] = {0, 0, 0, 0};
  bool mpuOk = false;
  bool tofOk = false;
  uint8_t tofStatus = QC_TOF_STATUS_NO_SAMPLE;
  bool outputEnabled = QC_ENABLE_MOTORS != 0;
};

struct QuadPidAxis {
  float integral = 0.0f;
};

class QuadController {
public:
  bool begin(const char *nodeName, bool useMpuInt = true) {
    name = nodeName;
    Wire.begin(QC_I2C_SDA, QC_I2C_SCL);
    Wire.setClock(400000);
    Wire.setTimeOut(QC_I2C_TIMEOUT_MS);
    delay(20);
    mpuOk = initMpu6050(useMpuInt);
    if (mpuOk) {
      mpuOk = calibrateMpu6050();
    }

    tofOk = initTofSensor();
    telem.tofStatus = tofOk ? QC_TOF_STATUS_NO_SAMPLE : QC_TOF_STATUS_IO_ERROR;

    initMotors();
    stopMotors();
    lastSensorUs = micros();

    Serial.print("{\"node\":\"");
    Serial.print(name);
    Serial.print("\",\"event\":\"quad_init\",\"mpu_ok\":");
    Serial.print(mpuOk ? "true" : "false");
    Serial.print(",\"tof_ok\":");
    Serial.print(tofOk ? "true" : "false");
    Serial.print(",\"tof_profile\":\"long_range\",\"tof_period_ms\":");
    Serial.print(QC_TOF_PERIOD_MS);
    Serial.print(",\"motor_output_enabled\":");
    Serial.print(QC_ENABLE_MOTORS ? "true" : "false");
    Serial.println("}");
    return mpuOk;
  }

  void setCommand(const QuadCommand &next) {
    const bool wasArmed = cmd.armed;
    cmd = next;
    cmd.throttle = constrain(cmd.throttle, 0, 1000);
    cmd.rollDeg10 = constrain(cmd.rollDeg10, -300, 300);
    cmd.pitchDeg10 = constrain(cmd.pitchDeg10, -300, 300);
    cmd.yawDeg10 = constrain(cmd.yawDeg10, -500, 500);
    cmd.altitudeCm = constrain(cmd.altitudeCm, 10, 200);
    lastCommandMs = millis();
    if (!wasArmed && cmd.armed) {
      beginTakeoffTracking(lastCommandMs);
    } else if (wasArmed && !cmd.armed) {
      resetTakeoffTracking();
    }
  }

  void testMotor(uint8_t index, uint16_t duty, uint32_t durationMs = 1000) {
    motorTestIndex = index;
    motorTestDuty = constrain(duty, 0, QC_MOTOR_MAX_DUTY);
    motorTestUntilMs = millis() + durationMs;
  }

  void disarm() {
    cmd.armed = false;
    cmd.throttle = 0;
    motorTestUntilMs = 0;
    resetTakeoffTracking();
    stopMotors();
  }

  void update(uint32_t commandTimeoutMs) {
    updateSensors();

    uint32_t now = millis();
    if (now < motorTestUntilMs) {
      resetPid();
      for (int i = 0; i < 4; ++i) {
        uint16_t duty = (motorTestIndex == 255 || motorTestIndex == i) ? motorTestDuty : 0;
        writeMotorSlewed(i, duty);
      }
      pollTof(now);
      return;
    }

    bool commandFresh = now - lastCommandMs <= commandTimeoutMs;
    if (!cmd.armed || !commandFresh) {
      resetPid();
      resetTakeoffTracking();
      stopMotors();
      pollTof(now);
      return;
    }
    if (!telem.mpuOk) {
      resetPid();
      stopMotors();
      pollTof(now);
      return;
    }
    if (armedSinceMs == 0) {
      // A fresh command may resume after a hard timeout while its armed bit is
      // still set. Start a new launch state instead of inheriting stale flight
      // authority from before the interruption.
      beginTakeoffTracking(now);
    }

    const int targetBase = throttleToBaseDuty(cmd.throttle);
    int base = slewBaseDuty(targetBase);
    updateTakeoffTracking(now, base);
    const bool attitudePidActive = base > QC_MOTOR_ACTIVE_THROTTLE;
    const bool takeoffCorrectionRampComplete =
        airborne && now - airborneSinceMs >= QC_TAKEOFF_CORRECTION_RAMP_MS;
    const bool altitudePidActive =
        attitudePidActive && cmd.throttle > QC_MOTOR_ACTIVE_THROTTLE &&
        takeoffCorrectionRampComplete;
    const uint32_t integralDelayMs = airborneConfirmedByTof
                                         ? QC_TAKEOFF_CORRECTION_RAMP_MS
                                         : QC_TAKEOFF_FALLBACK_INTEGRAL_DELAY_MS;
    const bool takeoffIntegralReady =
        airborne && now - airborneSinceMs >= integralDelayMs;
    if (!attitudePidActive || !takeoffIntegralReady) {
      // The frame cannot respond normally while supported by the floor. Clear
      // all accumulated corrections until liftoff and its short authority ramp
      // complete, while still allowing bounded P/D stabilization below.
      resetPid();
    }

    const float rollIntegralBefore = rollPid.integral;
    const float pitchIntegralBefore = pitchPid.integral;
    const float yawIntegralBefore = yawPid.integral;
    const float altIntegralBefore = altPid.integral;

    const bool altitudeCorrectionActive =
        altitudePidActive && cmd.altitudeHold && telem.tofOk && telem.altitudeCm > 0;
    if (altitudeCorrectionActive) {
      base += computeAltitudeCorrection();
    } else {
      altPid.integral = 0.0f;
    }
    const bool baseSaturated = base < 0 || base > QC_MOTOR_MAX_DUTY;
    base = constrain(base, 0, QC_MOTOR_MAX_DUTY);

    int rollCorr = attitudePidActive
                       ? computeAngleCorrection(cmd.rollDeg10 / 10.0f + QC_ROLL_TRIM_DEG,
                                                telem.rollDeg10 / 10.0f,
                                                gyroRateXDeg,
                                                rollPid)
                       : 0;
    int pitchCorr = attitudePidActive
                        ? computeAngleCorrection(cmd.pitchDeg10 / 10.0f + QC_PITCH_TRIM_DEG,
                                                 telem.pitchDeg10 / 10.0f,
                                                 gyroRateYDeg,
                                                 pitchPid)
                        : 0;
    int yawCorr = attitudePidActive
                      ? computeYawCorrection(cmd.yawDeg10 / 10.0f, gyroRateZDeg)
                      : 0;

    applyTakeoffCorrectionAuthority(now, rollCorr, pitchCorr, yawCorr);

    int mixed[4];
    //                     pitch     roll      yaw (CW=+, CCW=-)
    mixed[0] = trimmedBaseDuty(base, 0) - pitchCorr + rollCorr - yawCorr; // GPIO0 FL
    mixed[1] = trimmedBaseDuty(base, 1) - pitchCorr - rollCorr + yawCorr; // GPIO1 FR
    mixed[2] = trimmedBaseDuty(base, 2) + pitchCorr + rollCorr + yawCorr; // GPIO3 RL
    mixed[3] = trimmedBaseDuty(base, 3) + pitchCorr - rollCorr - yawCorr; // GPIO10 RR
    const bool mixSaturated = normalizeMotorMix(mixed);
    if (baseSaturated || mixSaturated) {
      // Do not retain integration performed during a cycle where the motors
      // cannot realize the requested correction.
      rollPid.integral = rollIntegralBefore;
      pitchPid.integral = pitchIntegralBefore;
      yawPid.integral = yawIntegralBefore;
      if (altitudeCorrectionActive) {
        altPid.integral = altIntegralBefore;
      }
    }

    for (int i = 0; i < 4; ++i) {
      uint16_t duty = constrain(mixed[i], 0, QC_MOTOR_MAX_DUTY);
      writeMotorSlewed(i, duty);
    }
    // ToF uses the shared I2C bus and may wait for a transaction timeout. Poll
    // it after this cycle's PWM outputs are committed so it cannot delay PID.
    pollTof(now);
  }

  const QuadTelemetry &telemetry() const {
    return telem;
  }

private:
  const char *name = "quad";
  QuadCommand cmd;
  QuadTelemetry telem;
  uint32_t motorTestUntilMs = 0;
  uint8_t motorTestIndex = 255;
  uint16_t motorTestDuty = 0;
  uint16_t motorDutyOut[4] = {0, 0, 0, 0};
  uint16_t baseDutyOut = 0;
  QuadPidAxis rollPid;
  QuadPidAxis pitchPid;
  QuadPidAxis yawPid;
  QuadPidAxis altPid;
  bool mpuOk = false;
  bool mpuInterruptEnabled = false;
  bool tofOk = false;
  uint8_t mpuReadFailures = 0;
  uint8_t tofIoFailures = 0;
  uint32_t lastSensorUs = 0;
  uint32_t lastMpuReadUs = 0;
  uint32_t lastMpuGoodUs = 0;
  uint32_t lastMpuInterruptCount = 0;
  uint32_t lastTofPollMs = 0;
  uint32_t lastTofSampleMs = 0;
  uint32_t tofFaultStartedMs = 0;
  uint32_t lastTofRecoveryMs = 0;
  uint32_t lastCommandMs = 0;
  uint32_t armedSinceMs = 0;
  uint32_t takeoffCandidateSinceMs = 0;
  uint32_t takeoffFallbackSinceMs = 0;
  uint32_t airborneSinceMs = 0;
  int16_t armAltitudeReferenceCm = -1;
  bool airborne = false;
  bool airborneConfirmedByTof = false;
  float rollEstimate = 0.0f;
  float pitchEstimate = 0.0f;
  float gyroBiasX = 0.0f;
  float gyroBiasY = 0.0f;
  float gyroBiasZ = 0.0f;
  float rollAccelReferenceDeg = 0.0f;
  float pitchAccelReferenceDeg = 0.0f;
  float gyroRateXDeg = 0.0f;
  float gyroRateYDeg = 0.0f;
  float gyroRateZDeg = 0.0f;
  float lastDtSeconds = 0.004f;
  float altitudeFilteredCm = -1.0f;
  float altitudeRateCms = 0.0f;
  uint32_t lastAltitudeSampleMs = 0;
  uint32_t lastTofValidMs = 0;

#if QC_HAS_VL53L0X
  Adafruit_VL53L0X tof;
#endif

  float clampFloat(float value, float low, float high) {
    if (value < low) return low;
    if (value > high) return high;
    return value;
  }

  int clampCorrection(float value, int limit) {
    return (int)roundf(clampFloat(value, (float)-limit, (float)limit));
  }

  int throttleToBaseDuty(int16_t throttle) const {
    return (int)(((uint32_t)throttle * QC_MOTOR_MAX_DUTY + 500u) / 1000u);
  }

  int trimmedBaseDuty(int baseDuty, uint8_t motorIndex) const {
    return (int)(((uint32_t)baseDuty *
                  QC_MOTOR_BASE_GAIN_PERMILLE[motorIndex] + 500u) /
                 1000u);
  }

  int slewBaseDuty(int targetDuty) {
    const uint16_t target = constrain(targetDuty, 0, QC_MOTOR_MAX_DUTY);
    if (target > baseDutyOut + QC_BASE_DUTY_RISE_STEP) {
      baseDutyOut += QC_BASE_DUTY_RISE_STEP;
    } else if (baseDutyOut > target + QC_BASE_DUTY_FALL_STEP) {
      baseDutyOut -= QC_BASE_DUTY_FALL_STEP;
    } else {
      baseDutyOut = target;
    }
    return baseDutyOut;
  }

  bool hasFreshTofRange() const {
    return telem.tofOk && telem.tofStatus == 0 && telem.altitudeCm >= 0;
  }

  void beginTakeoffTracking(uint32_t nowMs) {
    airborne = false;
    airborneSinceMs = 0;
    takeoffCandidateSinceMs = 0;
    takeoffFallbackSinceMs = 0;
    armedSinceMs = nowMs;
    armAltitudeReferenceCm = hasFreshTofRange() ? telem.altitudeCm : -1;
    airborneConfirmedByTof = false;
    resetPid();
  }

  void resetTakeoffTracking() {
    airborne = false;
    airborneSinceMs = 0;
    takeoffCandidateSinceMs = 0;
    takeoffFallbackSinceMs = 0;
    armedSinceMs = 0;
    armAltitudeReferenceCm = -1;
    airborneConfirmedByTof = false;
  }

  void markAirborne(uint32_t nowMs, bool confirmedByTof) {
    airborne = true;
    airborneConfirmedByTof = confirmedByTof;
    airborneSinceMs = nowMs;
    takeoffCandidateSinceMs = 0;
    takeoffFallbackSinceMs = 0;
    resetPid();
  }

  void updateTakeoffTracking(uint32_t nowMs, int baseDuty) {
    if (airborne || !cmd.armed) {
      return;
    }

    const bool freshRange = hasFreshTofRange();
    if (armAltitudeReferenceCm < 0 && freshRange &&
        nowMs - armedSinceMs <= 350) {
      armAltitudeReferenceCm = telem.altitudeCm;
    }

    const bool tofShowsLiftoff = freshRange && armAltitudeReferenceCm >= 0 &&
                                 telem.altitudeCm >=
                                     armAltitudeReferenceCm + QC_TAKEOFF_CLEARANCE_CM;
    if (!tofShowsLiftoff) {
      takeoffCandidateSinceMs = 0;
    } else if (takeoffCandidateSinceMs == 0) {
      takeoffCandidateSinceMs = nowMs;
    } else if (nowMs - takeoffCandidateSinceMs >= QC_TAKEOFF_CONFIRM_MS) {
      markAirborne(nowMs, true);
      return;
    }

    const bool fallbackEligible =
        (!freshRange || armAltitudeReferenceCm < 0) &&
        baseDuty >= QC_TAKEOFF_FALLBACK_DUTY;
    if (!fallbackEligible) {
      takeoffFallbackSinceMs = 0;
    } else if (takeoffFallbackSinceMs == 0) {
      takeoffFallbackSinceMs = nowMs;
    } else if (nowMs - takeoffFallbackSinceMs >=
               QC_TAKEOFF_FALLBACK_CONFIRM_MS) {
      markAirborne(nowMs, false);
    }
  }

  void applyTakeoffCorrectionAuthority(uint32_t nowMs, int &rollCorr,
                                       int &pitchCorr, int &yawCorr) {
    float authority = QC_GROUND_CORRECTION_SCALE;
    if (airborne) {
      const float progress = clampFloat(
          (float)(nowMs - airborneSinceMs) /
              (float)QC_TAKEOFF_CORRECTION_RAMP_MS,
          0.0f, 1.0f);
      authority += (1.0f - QC_GROUND_CORRECTION_SCALE) * progress;
    }

    rollCorr = (int)roundf(rollCorr * authority);
    pitchCorr = (int)roundf(pitchCorr * authority);
    yawCorr = (int)roundf(yawCorr * authority);
    if (!airborne) {
      rollCorr = constrain(rollCorr, -QC_GROUND_MAX_ANGLE_CORR,
                           QC_GROUND_MAX_ANGLE_CORR);
      pitchCorr = constrain(pitchCorr, -QC_GROUND_MAX_ANGLE_CORR,
                            QC_GROUND_MAX_ANGLE_CORR);
      yawCorr = constrain(yawCorr, -QC_GROUND_MAX_YAW_CORR,
                          QC_GROUND_MAX_YAW_CORR);
    }
  }

  void resetPid() {
    rollPid.integral = 0.0f;
    pitchPid.integral = 0.0f;
    yawPid.integral = 0.0f;
    altPid.integral = 0.0f;
    altitudeRateCms = 0.0f;
  }

  int computeAngleCorrection(float targetDeg, float currentDeg, float gyroRateDeg,
                             QuadPidAxis &pid) {
    float errorDeg = targetDeg - currentDeg;
    if (fabsf(errorDeg) < 0.25f) {
      errorDeg = 0.0f;
    }

    if (fabsf(errorDeg) <= QC_ANGLE_I_ZONE_DEG || pid.integral * errorDeg < 0.0f) {
      pid.integral += errorDeg * QC_ANGLE_KI * lastDtSeconds;
      pid.integral = clampFloat(pid.integral, -QC_ANGLE_I_LIMIT, QC_ANGLE_I_LIMIT);
    }

    float correction = errorDeg * QC_ANGLE_KP + pid.integral -
                       gyroRateDeg * QC_RATE_DAMP_KD;
    return clampCorrection(correction, QC_MAX_ANGLE_CORR);
  }

  int computeYawCorrection(float targetRateDeg, float currentRateDeg) {
    float errorDeg = targetRateDeg - currentRateDeg;
    if (fabsf(errorDeg) < 0.8f) {
      errorDeg = 0.0f;
    }

    if (fabsf(errorDeg) <= QC_YAW_I_ZONE_DPS || yawPid.integral * errorDeg < 0.0f) {
      yawPid.integral += errorDeg * QC_YAW_RATE_KI * lastDtSeconds;
      yawPid.integral = clampFloat(yawPid.integral, -QC_YAW_I_LIMIT, QC_YAW_I_LIMIT);
    }

    float correction = errorDeg * QC_YAW_RATE_KP + yawPid.integral;
    return clampCorrection(correction, QC_MAX_YAW_CORR);
  }

  int computeAltitudeCorrection() {
    float altitudeCm = altitudeFilteredCm > 0.0f ? altitudeFilteredCm : (float)telem.altitudeCm;
    float errorCm = (float)cmd.altitudeCm - altitudeCm;
    if (fabsf(errorCm) < 1.5f) {
      errorCm = 0.0f;
    }

    if (fabsf(errorCm) <= QC_ALT_I_ZONE_CM || altPid.integral * errorCm < 0.0f) {
      altPid.integral += errorCm * QC_ALT_KI * lastDtSeconds;
      altPid.integral = clampFloat(altPid.integral, -QC_ALT_I_LIMIT, QC_ALT_I_LIMIT);
    }

    float correction = errorCm * QC_ALT_KP + altPid.integral -
                       altitudeRateCms * QC_ALT_RATE_KD;
    return clampCorrection(correction, QC_MAX_ALT_CORR);
  }

  bool normalizeMotorMix(int mixed[4]) {
    int high = mixed[0];
    int low = mixed[0];
    for (int i = 1; i < 4; ++i) {
      if (mixed[i] > high) {
        high = mixed[i];
      }
      if (mixed[i] < low) {
        low = mixed[i];
      }
    }

    // Only report true saturation when the highest motor exceeds the
    // hardware maximum — the correction can no longer be fully realized.
    // When a motor clips to zero (low < 0), the opposite motors still
    // deliver the correction, so the integral should keep building to
    // compensate for CG or thrust imbalances.
    const bool saturated = high > QC_MOTOR_MAX_DUTY;
    if (high > QC_MOTOR_MAX_DUTY) {
      int overflow = high - QC_MOTOR_MAX_DUTY;
      for (int i = 0; i < 4; ++i) {
        mixed[i] -= overflow;
      }
    }
    return saturated;
  }

  bool initMpu6050(bool useMpuInt) {
    Wire.beginTransmission(QC_MPU_ADDR);
    if (Wire.endTransmission() != 0) {
      return false;
    }

    if (!writeMpuRegister(0x6B, 0x00) || // wake
        !writeMpuRegister(0x19, QC_MPU_SAMPLE_DIVIDER) || // 250 Hz sample rate
        !writeMpuRegister(0x1A, 0x04) || // low-pass filter (20Hz to block motor vibrations)
        !writeMpuRegister(0x1B, 0x08) || // gyro +/- 500 dps
        !writeMpuRegister(0x1C, 0x08) || // accel +/- 4 g
        !writeMpuRegister(0x37, 0x00) || // INT active-high, push-pull, pulsed
        !writeMpuRegister(0x38, 0x01)) { // data-ready interrupt enable
      return false;
    }
    
    if (useMpuInt) {
      pinMode(QC_MPU_INT_PIN, INPUT);
      qcMpuDataReadyCount = 0;
      attachInterrupt(digitalPinToInterrupt(QC_MPU_INT_PIN), qcMpuDataReadyIsr, RISING);
    }
    mpuInterruptEnabled = true;
    delay(100);
    return true;
  }

  bool calibrateMpu6050() {
    int64_t sumX = 0;
    int64_t sumY = 0;
    int64_t sumZ = 0;
    float sumRollAccelDeg = 0.0f;
    float sumPitchAccelDeg = 0.0f;
    uint16_t good = 0;

    Serial.print("{\"node\":\"");
    Serial.print(name);
    Serial.print("\",\"event\":\"gyro_calibration_started\",\"duration_ms\":");
    Serial.print(QC_GYRO_CAL_DURATION_MS);
    Serial.println("}");

    const uint32_t startedMs = millis();
    while ((uint32_t)(millis() - startedMs) < QC_GYRO_CAL_DURATION_MS) {
      int16_t ax, ay, az, gx, gy, gz;
      if (readMpuRaw(ax, ay, az, gx, gy, gz)) {
        sumX += gx;
        sumY += gy;
        sumZ += gz;
        const float axg = ax / 8192.0f;
        const float ayg = ay / 8192.0f;
        const float azg = az / 8192.0f;
        sumRollAccelDeg += atan2f(ayg, azg) * 57.2957795f;
        sumPitchAccelDeg += atan2f(-axg, sqrtf(ayg * ayg + azg * azg)) * 57.2957795f;
        good++;
      }
      delay(QC_GYRO_CAL_SAMPLE_PERIOD_MS);
    }

    const bool calibrated = good >= QC_GYRO_CAL_MIN_SAMPLES;
    if (calibrated) {
      gyroBiasX = (float)sumX / (float)good;
      gyroBiasY = (float)sumY / (float)good;
      gyroBiasZ = (float)sumZ / (float)good;
      rollAccelReferenceDeg = sumRollAccelDeg / (float)good;
      pitchAccelReferenceDeg = sumPitchAccelDeg / (float)good;
      rollEstimate = 0.0f;
      pitchEstimate = 0.0f;
    }
    lastMpuInterruptCount = qcMpuDataReadyCount;
    lastMpuReadUs = micros();
    lastMpuGoodUs = calibrated ? lastMpuReadUs : 0;
    mpuReadFailures = 0;

    Serial.print("{\"node\":\"");
    Serial.print(name);
    Serial.print("\",\"event\":\"gyro_calibration_complete\",\"samples\":");
    Serial.print(good);
    Serial.print(",\"valid\":");
    Serial.print(calibrated ? "true" : "false");
    Serial.print(",\"bias_dps\":[");
    Serial.print(gyroBiasX / 65.5f, 3);
    Serial.print(",");
    Serial.print(gyroBiasY / 65.5f, 3);
    Serial.print(",");
    Serial.print(gyroBiasZ / 65.5f, 3);
    Serial.print("],\"attitude_reference_deg\":[");
    Serial.print(rollAccelReferenceDeg, 2);
    Serial.print(",");
    Serial.print(pitchAccelReferenceDeg, 2);
    Serial.println("]}");
    return calibrated;
  }

  bool writeMpuRegister(uint8_t reg, uint8_t value) {
    Wire.beginTransmission(QC_MPU_ADDR);
    Wire.write(reg);
    Wire.write(value);
    return Wire.endTransmission() == 0;
  }

  bool readMpuRawInternal(int16_t &ax, int16_t &ay, int16_t &az,
                          int16_t &gx, int16_t &gy, int16_t &gz) {
    Wire.beginTransmission(QC_MPU_ADDR);
    Wire.write(0x3B);
    if (Wire.endTransmission(false) != 0) {
      return false;
    }
    if (Wire.requestFrom((int)QC_MPU_ADDR, 14) != 14) {
      return false;
    }

    ax = ((int16_t)Wire.read() << 8) | Wire.read();
    ay = ((int16_t)Wire.read() << 8) | Wire.read();
    az = ((int16_t)Wire.read() << 8) | Wire.read();
    Wire.read();
    Wire.read();
    gx = ((int16_t)Wire.read() << 8) | Wire.read();
    gy = ((int16_t)Wire.read() << 8) | Wire.read();
    gz = ((int16_t)Wire.read() << 8) | Wire.read();
    return true;
  }

  bool readMpuRaw(int16_t &ax, int16_t &ay, int16_t &az,
                  int16_t &gx, int16_t &gy, int16_t &gz) {
    if (!readMpuRawInternal(ax, ay, az, gx, gy, gz)) {
      return false;
    }

    // MPU6050 X arrow points forward (toward USB-C / front of quad).
    // No axis rotation needed; raw sensor axes are already correct.
    return true;
  }

  void updateSensors() {
    uint32_t nowUs = micros();
    const uint32_t interruptCount = qcMpuDataReadyCount;
    const bool dataReady = !mpuInterruptEnabled ||
                           interruptCount != lastMpuInterruptCount ||
                           (uint32_t)(nowUs - lastMpuReadUs) >= QC_MPU_INTERRUPT_FALLBACK_US;

    if (!mpuOk) {
      telem.mpuOk = false;
      gyroRateXDeg = 0.0f;
      gyroRateYDeg = 0.0f;
      gyroRateZDeg = 0.0f;
      return;
    }

    if (!dataReady) {
      if (lastMpuGoodUs == 0 ||
          (uint32_t)(nowUs - lastMpuGoodUs) > QC_MPU_STALE_US) {
        telem.mpuOk = false;
        gyroRateXDeg = 0.0f;
        gyroRateYDeg = 0.0f;
        gyroRateZDeg = 0.0f;
      }
      return;
    }

    lastMpuInterruptCount = interruptCount;
    lastMpuReadUs = nowUs;
    float dt = (nowUs - lastSensorUs) / 1000000.0f;
    if (dt <= 0.0f || dt > 0.2f) {
      dt = 0.004f;
    }
    lastDtSeconds = dt;
    lastSensorUs = nowUs;

    int16_t ax, ay, az, gx, gy, gz;
    if (readMpuRaw(ax, ay, az, gx, gy, gz)) {
      float axg = ax / 8192.0f;
      float ayg = ay / 8192.0f;
      float azg = az / 8192.0f;
      float gyroX = ((float)gx - gyroBiasX) / 65.5f;
      float gyroY = ((float)gy - gyroBiasY) / 65.5f;
      float gyroZ = ((float)gz - gyroBiasZ) / 65.5f;

      gyroRateXDeg += (gyroX - gyroRateXDeg) * QC_GYRO_LPF_ALPHA;
      gyroRateYDeg += (gyroY - gyroRateYDeg) * QC_GYRO_LPF_ALPHA;
      gyroRateZDeg += (gyroZ - gyroRateZDeg) * QC_GYRO_LPF_ALPHA;

      float rollAccel = atan2f(ayg, azg) * 57.2957795f - rollAccelReferenceDeg;
      float pitchAccel = atan2f(-axg, sqrtf(ayg * ayg + azg * azg)) * 57.2957795f - pitchAccelReferenceDeg;
      rollEstimate = 0.98f * (rollEstimate + gyroRateXDeg * dt) + 0.02f * rollAccel;
      pitchEstimate = 0.98f * (pitchEstimate + gyroRateYDeg * dt) + 0.02f * pitchAccel;

      telem.rollDeg10 = (int16_t)(rollEstimate * 10.0f);
      telem.pitchDeg10 = (int16_t)(pitchEstimate * 10.0f);
      telem.yawRateDeg10 = (int16_t)(gyroRateZDeg * 10.0f);
      telem.mpuOk = true;
      lastMpuGoodUs = nowUs;
      mpuReadFailures = 0;
    } else {
      if (mpuReadFailures < 255) {
        mpuReadFailures++;
      }
      // One I2C miss is not proof that the MPU disconnected. Hold the latest
      // estimate for a few control cycles, then stop if the data is truly stale.
      if (mpuReadFailures >= QC_MPU_MAX_CONSECUTIVE_FAILURES ||
          lastMpuGoodUs == 0 ||
          (uint32_t)(nowUs - lastMpuGoodUs) > QC_MPU_STALE_US) {
        telem.mpuOk = false;
        gyroRateXDeg = 0.0f;
        gyroRateYDeg = 0.0f;
        gyroRateZDeg = 0.0f;
      }
    }
  }

  bool initTofSensor() {
#if QC_HAS_VL53L0X
    bool ready = tof.begin(QC_TOF_I2C_ADDRESS, false, &Wire,
                           Adafruit_VL53L0X::VL53L0X_SENSE_LONG_RANGE);
    Wire.setClock(400000);
    Wire.setTimeOut(QC_I2C_TIMEOUT_MS);
    if (ready) {
      ready = tof.startRangeContinuous(QC_TOF_PERIOD_MS);
    }
    if (ready) {
      tofIoFailures = 0;
      tofFaultStartedMs = 0;
      lastTofPollMs = 0;
    }
    return ready;
#else
    return false;
#endif
  }

  void holdOrExpireTof(uint32_t now, uint8_t failureStatus) {
    if (lastTofValidMs == 0) {
      telem.tofOk = false;
      telem.tofStatus = lastTofSampleMs != 0 &&
                                now - lastTofSampleMs > QC_TOF_STALE_MS
                            ? QC_TOF_STATUS_STALE
                            : failureStatus;
      return;
    }
    const uint32_t ageMs = now - lastTofValidMs;
    if (ageMs <= QC_TOF_HOLD_LAST_MS && telem.altitudeCm > 0) {
      telem.tofOk = true;
      telem.tofStatus = QC_TOF_STATUS_HELD;
      altitudeRateCms *= 0.75f;
      return;
    }

    telem.tofOk = false;
    telem.tofStatus = ageMs > QC_TOF_STALE_MS ? QC_TOF_STATUS_STALE : failureStatus;
  }

  void pollTof(uint32_t now) {
#if QC_HAS_VL53L0X
    if (!tofOk) {
      holdOrExpireTof(now, QC_TOF_STATUS_IO_ERROR);
      if (tofFaultStartedMs == 0) {
        tofFaultStartedMs = now;
      }
      // Reinitialization is deliberately disarmed-only because VL53L0X setup
      // is blocking. A recovery attempt can never steal time from flight PID.
      if (!cmd.armed && now - tofFaultStartedMs >= QC_TOF_RECOVERY_DELAY_MS &&
          now - lastTofRecoveryMs >= QC_TOF_RECOVERY_RETRY_MS) {
        lastTofRecoveryMs = now;
        tofOk = initTofSensor();
        if (tofOk) {
          telem.tofStatus = QC_TOF_STATUS_NO_SAMPLE;
        }
      }
      return;
    }

    if (now - lastTofPollMs < QC_TOF_POLL_PERIOD_MS) {
      return;
    }
    lastTofPollMs = now;

    const bool rangeComplete = tof.isRangeComplete();
    if (tof.Status != VL53L0X_ERROR_NONE) {
      if (tofIoFailures < 255) {
        tofIoFailures++;
      }
      if (tofIoFailures >= QC_TOF_MAX_IO_FAILURES) {
        tofOk = false;
        if (tofFaultStartedMs == 0) {
          tofFaultStartedMs = now;
        }
      }
      holdOrExpireTof(now, QC_TOF_STATUS_IO_ERROR);
      return;
    }

    if (rangeComplete) {
      const uint16_t mm = tof.readRangeResult();
      const uint8_t rangeStatus = tof.readRangeStatus();
      lastTofSampleMs = now;
      if (tof.Status != VL53L0X_ERROR_NONE) {
        if (tofIoFailures < 255) {
          tofIoFailures++;
        }
        if (tofIoFailures >= QC_TOF_MAX_IO_FAILURES) {
          tofOk = false;
          if (tofFaultStartedMs == 0) {
            tofFaultStartedMs = now;
          }
        }
        holdOrExpireTof(now, QC_TOF_STATUS_IO_ERROR);
        return;
      }

      tofIoFailures = 0;
      tofFaultStartedMs = 0;
      telem.tofStatus = rangeStatus;
      if (rangeStatus == 0 && mm > 0 && mm <= 2000) {
        float rawCm = mm * 0.1f;
        if (altitudeFilteredCm < 0.0f) {
          altitudeFilteredCm = rawCm;
          altitudeRateCms = 0.0f;
        } else {
          float previousCm = altitudeFilteredCm;
          altitudeFilteredCm += (rawCm - altitudeFilteredCm) * QC_TOF_LPF_ALPHA;
          uint32_t dtMs = lastAltitudeSampleMs == 0 ? QC_TOF_PERIOD_MS : now - lastAltitudeSampleMs;
          if (dtMs > 0 && dtMs < 300) {
            float rate = (altitudeFilteredCm - previousCm) * 1000.0f / (float)dtMs;
            altitudeRateCms += (rate - altitudeRateCms) * 0.35f;
          }
        }
        lastAltitudeSampleMs = now;
        lastTofValidMs = now;
        telem.altitudeCm = (int16_t)roundf(altitudeFilteredCm);
        telem.tofOk = true;
      } else {
        holdOrExpireTof(now, rangeStatus);
      }
    }

    // A floor reflection can occasionally be invalid near the VL53L0X's
    // close-range limit. Keep the last valid sample briefly instead of
    // reporting a false hardware disconnect on one bad reading.
    if (lastTofValidMs == 0 || now - lastTofValidMs > QC_TOF_HOLD_LAST_MS) {
      holdOrExpireTof(now, telem.tofStatus);
    }
#else
    (void)now;
    telem.tofOk = false;
#endif
  }

  void initMotors() {
    for (int i = 0; i < 4; ++i) {
#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
      ledcAttach(QC_MOTOR_PIN[i], QC_PWM_FREQ, QC_PWM_BITS);
#else
      ledcSetup(QC_MOTOR_CH[i], QC_PWM_FREQ, QC_PWM_BITS);
      ledcAttachPin(QC_MOTOR_PIN[i], QC_MOTOR_CH[i]);
#endif
    }
  }

  void writeMotor(uint8_t motor, uint16_t duty) {
    if (motor >= 4) {
      return;
    }
    if (!QC_ENABLE_MOTORS) {
      duty = 0;
    }
#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
    ledcWrite(QC_MOTOR_PIN[motor], duty);
#else
    ledcWrite(QC_MOTOR_CH[motor], duty);
#endif
  }

  void writeMotorSlewed(uint8_t motor, uint16_t targetDuty) {
    if (motor >= 4) {
      return;
    }

    uint16_t current = motorDutyOut[motor];
    uint16_t duty = targetDuty;
    if (duty > current + QC_MOTOR_DUTY_RISE_STEP) {
      duty = current + QC_MOTOR_DUTY_RISE_STEP;
    } else if (current > duty + QC_MOTOR_DUTY_FALL_STEP) {
      duty = current - QC_MOTOR_DUTY_FALL_STEP;
    }

    motorDutyOut[motor] = duty;
    telem.motorDuty[motor] = duty;
    writeMotor(motor, duty);
  }

  void stopMotors() {
    baseDutyOut = 0;
    for (int i = 0; i < 4; ++i) {
      motorDutyOut[i] = 0;
      telem.motorDuty[i] = 0;
      writeMotor(i, 0);
    }
  }
};
