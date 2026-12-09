#include <Wire.h>
#include <Adafruit_VL53L0X.h>
#include "../common/swarmauth_common.h"

// Board 3: malicious/attacker node.
// Generic placeholder MACs — replace with the STA MACs of your ground bridge, leader, and follower.
const uint8_t GROUND_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
const uint8_t LEADER_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
const uint8_t FOLLOWER_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x03};

// Same as ground_bridge.ino, used for authenticated security-demo control.
const uint8_t ATTACK_CONTROL_PSK[SA_KEY_LEN] = {
  0xA0, 0x14, 0x74, 0x31, 0x55, 0xCE, 0x92, 0x0B,
  0x63, 0xD1, 0x08, 0xFE, 0x9B, 0x20, 0x13, 0x7D,
  0x42, 0x31, 0x50, 0xA9, 0xE1, 0x8D, 0x33, 0xBA,
  0x72, 0x9E, 0x48, 0xC4, 0x29, 0x11, 0xF8, 0x66
};

// Deliberately wrong secret. This proves HMAC-based authentication.
const uint8_t WRONG_PSK[SA_KEY_LEN] = {
  0xDE, 0xAD, 0xBE, 0xEF, 0x02, 0x04, 0x06, 0x08,
  0x10, 0x12, 0x14, 0x16, 0x18, 0x20, 0x22, 0x24,
  0x26, 0x28, 0x30, 0x32, 0x34, 0x36, 0x38, 0x40,
  0x42, 0x44, 0x46, 0x48, 0x50, 0x52, 0x54, 0x56
};

SaRxQueue rxQueue;
uint32_t seqNo = 1;
uint32_t groundCounterLast = 0;
uint32_t burstUntilMs = 0;
uint32_t lastBurstMs = 0;
uint32_t lastGroundPacketMs = 0;
uint32_t telemetryCounter = 1;
uint32_t lastTelemetryMs = 0;

static const uint8_t MALICIOUS_I2C_SDA = 4;
static const uint8_t MALICIOUS_I2C_SCL = 5;
static const uint8_t MALICIOUS_MPU_INT_PIN = 7;
static const uint8_t MALICIOUS_MPU_ADDR = 0x68;
static const uint32_t MALICIOUS_MPU_INTERRUPT_FALLBACK_MS = 40;
static const uint32_t MALICIOUS_MPU_RETRY_MS = 2000;
static const uint8_t MALICIOUS_MPU_FAILURE_LIMIT = 4;
volatile uint32_t maliciousMpuDataReadyCount = 0;
bool maliciousMpuConfigured = false;
bool maliciousMpuHealthy = false;
uint8_t maliciousMpuFailures = 0;
uint32_t lastMpuPollMs = 0;
uint32_t lastMpuInitAttemptMs = 0;
uint32_t lastMpuDataReadyCount = 0;
uint32_t lastMpuSampleUs = 0;
bool maliciousAttitudeCalibrated = false;
float maliciousGyroBiasX = 0.0f;
float maliciousGyroBiasY = 0.0f;
float maliciousGyroBiasZ = 0.0f;
float maliciousRollReferenceDeg = 0.0f;
float maliciousPitchReferenceDeg = 0.0f;
float maliciousRollDeg = 0.0f;
float maliciousPitchDeg = 0.0f;

static const uint32_t MALICIOUS_MPU_CAL_DURATION_MS = 3000;
static const uint16_t MALICIOUS_MPU_CAL_SAMPLE_PERIOD_MS = 10;
static const uint16_t MALICIOUS_MPU_CAL_MIN_SAMPLES = 240;
static const float MALICIOUS_ATTITUDE_GYRO_WEIGHT = 0.98f;

void IRAM_ATTR onMaliciousMpuDataReady() {
  maliciousMpuDataReadyCount++;
}

static const uint8_t MALICIOUS_TOF_ADDR = 0x29;
static const uint32_t MALICIOUS_TOF_PERIOD_MS = 50;
static const uint32_t MALICIOUS_TOF_POLL_MS = 15;
static const uint32_t MALICIOUS_TOF_HOLD_MS = 300;
static const uint32_t MALICIOUS_TOF_STALE_MS = 700;
static const uint32_t MALICIOUS_TOF_RETRY_MS = 5000;
static const uint8_t MALICIOUS_TOF_FAILURE_LIMIT = 3;
static const uint8_t MALICIOUS_TOF_STATUS_HELD = 252;
static const uint8_t MALICIOUS_TOF_STATUS_STALE = 253;
static const uint8_t MALICIOUS_TOF_STATUS_IO_ERROR = 254;
static const uint8_t MALICIOUS_TOF_STATUS_NO_SAMPLE = 255;
Adafruit_VL53L0X maliciousTof;
bool maliciousTofConfigured = false;
bool maliciousTofHealthy = false;
uint8_t maliciousTofFailures = 0;
uint8_t maliciousTofStatus = MALICIOUS_TOF_STATUS_NO_SAMPLE;
int16_t maliciousRangeCm = -1;
float maliciousRangeFilteredCm = -1.0f;
uint32_t lastTofPollMs = 0;
uint32_t lastTofSampleMs = 0;
uint32_t lastTofValidMs = 0;
uint32_t lastTofInitAttemptMs = 0;

void logEvent(const char *event) {
  Serial.print("{\"node\":\"malicious\",\"event\":\"");
  Serial.print(event);
  Serial.println("\"}");
}

void sendFakeAuthReply() {
  SaAuthReplyPacket packet = {};
  uint8_t randomNonce[SA_NONCE_LEN];
  saRandomBytes(randomNonce, SA_NONCE_LEN);
  saFillHeader(packet.h, SA_PKT_AUTH_REPLY, SA_ROLE_FOLLOWER, seqNo++, 0, 0);
  memcpy(packet.leaderNonce, randomNonce, SA_NONCE_LEN);
  saRandomBytes(packet.followerNonce, SA_NONCE_LEN);
  saSignPacket(packet, WRONG_PSK);
  saSendPacket(LEADER_MAC, packet);
  logEvent("fake_auth_reply_sent");
}

void sendFakeHelloToFollower() {
  SaHelloPacket packet = {};
  saFillHeader(packet.h, SA_PKT_HELLO, SA_ROLE_LEADER, seqNo++, 0, 0);
  saRandomBytes(packet.leaderNonce, SA_NONCE_LEN);
  saSignPacket(packet, WRONG_PSK);
  saSendPacket(FOLLOWER_MAC, packet);
  logEvent("fake_hello_sent");
}

void sendUnauthorizedCommand(uint32_t observedGroundSession = 0) {
  SaCommandPacket packet = {};
  saFillHeader(packet.h, SA_PKT_COMMAND, SA_ROLE_LEADER, seqNo++, 0xBADCAFE,
               seqNo + 100);
  packet.sentMs = millis();
  packet.throttle = 600;
  packet.rollDeg10 = 120;
  packet.pitchDeg10 = -120;
  packet.yawDeg10 = 0;
  packet.altitudeCm = 40;
  packet.armed = 1;
  packet.mode = 1;
  saSignPacket(packet, WRONG_PSK);
  saSendPacket(FOLLOWER_MAC, packet);

  SaCommandPacket groundPacket = packet;
  saFillHeader(groundPacket.h, SA_PKT_COMMAND, SA_ROLE_GROUND, seqNo++,
               observedGroundSession,
               seqNo + 200);
  groundPacket.throttle = 900;
  saSignPacket(groundPacket, WRONG_PSK);
  saSendPacket(LEADER_MAC, groundPacket);
}

void startBurst() {
  burstUntilMs = millis() + 4000;
  lastBurstMs = 0;
  logEvent("unauthorized_burst_started");
}

void stopBurst() {
  burstUntilMs = 0;
  logEvent("unauthorized_burst_stopped");
}

void handleGroundControl(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaCommandPacket) || !saMacEquals(mac, GROUND_MAC)) {
    return;
  }

  SaCommandPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_COMMAND) ||
      packet.h.fromRole != SA_ROLE_GROUND ||
      !saVerifyPacket(packet, ATTACK_CONTROL_PSK) ||
      packet.h.counter <= groundCounterLast) {
    return;
  }

  groundCounterLast = packet.h.counter;
  lastGroundPacketMs = millis();

  if (packet.h.flags & SA_CMD_FLAG_ATTACK_STOP) {
    stopBurst();
  }
  if (packet.h.flags & SA_CMD_FLAG_ATTACK_FAKE_AUTH) {
    sendFakeAuthReply();
    sendFakeHelloToFollower();
  }
  if (packet.h.flags & SA_CMD_FLAG_ATTACK_BADTAG) {
    sendUnauthorizedCommand(packet.sentMs);
    logEvent("bad_tag_style_command_sent");
  }
  if (packet.h.flags & SA_CMD_FLAG_ATTACK_BURST) {
    startBurst();
  }

}

bool writeMaliciousMpuRegister(uint8_t reg, uint8_t value) {
  Wire.beginTransmission(MALICIOUS_MPU_ADDR);
  Wire.write(reg);
  Wire.write(value);
  return Wire.endTransmission() == 0;
}

bool readMaliciousMpuSample(int16_t &ax, int16_t &ay, int16_t &az,
                            int16_t &gx, int16_t &gy, int16_t &gz) {
  Wire.beginTransmission(MALICIOUS_MPU_ADDR);
  Wire.write(0x3B);
  if (Wire.endTransmission(false) != 0 ||
      Wire.requestFrom((int)MALICIOUS_MPU_ADDR, 14) != 14) {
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

bool calibrateMaliciousMpu() {
  Serial.print("{\"node\":\"malicious\",\"event\":\"gyro_calibration_started\",\"duration_ms\":");
  Serial.print(MALICIOUS_MPU_CAL_DURATION_MS);
  Serial.println("}");

  int64_t sumGx = 0;
  int64_t sumGy = 0;
  int64_t sumGz = 0;
  float sumRollDeg = 0.0f;
  float sumPitchDeg = 0.0f;
  uint16_t good = 0;
  const uint32_t startedMs = millis();
  while (millis() - startedMs < MALICIOUS_MPU_CAL_DURATION_MS) {
    int16_t ax, ay, az, gx, gy, gz;
    if (readMaliciousMpuSample(ax, ay, az, gx, gy, gz)) {
      const float axg = ax / 8192.0f;
      const float ayg = ay / 8192.0f;
      const float azg = az / 8192.0f;
      sumGx += gx;
      sumGy += gy;
      sumGz += gz;
      sumRollDeg += atan2f(ayg, azg) * 57.2957795f;
      sumPitchDeg +=
          atan2f(-axg, sqrtf(ayg * ayg + azg * azg)) * 57.2957795f;
      good++;
    }
    delay(MALICIOUS_MPU_CAL_SAMPLE_PERIOD_MS);
  }

  maliciousAttitudeCalibrated = good >= MALICIOUS_MPU_CAL_MIN_SAMPLES;
  if (maliciousAttitudeCalibrated) {
    maliciousGyroBiasX = (float)sumGx / good;
    maliciousGyroBiasY = (float)sumGy / good;
    maliciousGyroBiasZ = (float)sumGz / good;
    maliciousRollReferenceDeg = sumRollDeg / good;
    maliciousPitchReferenceDeg = sumPitchDeg / good;
    maliciousRollDeg = 0.0f;
    maliciousPitchDeg = 0.0f;
    lastMpuSampleUs = micros();
    lastMpuDataReadyCount = maliciousMpuDataReadyCount;
    maliciousMpuFailures = 0;
    maliciousMpuHealthy = true;
  } else {
    maliciousMpuHealthy = false;
    maliciousMpuConfigured = false;
  }

  Serial.print("{\"node\":\"malicious\",\"event\":\"gyro_calibration_complete\",\"samples\":");
  Serial.print(good);
  Serial.print(",\"valid\":");
  Serial.print(maliciousAttitudeCalibrated ? "true" : "false");
  Serial.print(",\"attitude_reference_deg\":[");
  Serial.print(maliciousRollReferenceDeg, 2);
  Serial.print(",");
  Serial.print(maliciousPitchReferenceDeg, 2);
  Serial.println("]}");
  return maliciousAttitudeCalibrated;
}

void updateMaliciousAttitude(int16_t ax, int16_t ay, int16_t az,
                             int16_t gx, int16_t gy, uint32_t nowUs) {
  if (!maliciousAttitudeCalibrated) {
    return;
  }
  float dt = (nowUs - lastMpuSampleUs) / 1000000.0f;
  if (dt <= 0.0f || dt > 0.2f) {
    dt = 0.01f;
  }
  lastMpuSampleUs = nowUs;

  const float axg = ax / 8192.0f;
  const float ayg = ay / 8192.0f;
  const float azg = az / 8192.0f;
  const float gyroRollDeg = ((float)gx - maliciousGyroBiasX) / 65.5f;
  const float gyroPitchDeg = -(((float)gy - maliciousGyroBiasY) / 65.5f);
  const float accelRollDeg =
      atan2f(ayg, azg) * 57.2957795f - maliciousRollReferenceDeg;
  const float accelPitchDeg =
      atan2f(-axg, sqrtf(ayg * ayg + azg * azg)) * 57.2957795f -
      maliciousPitchReferenceDeg;
  const float accelWeight = 1.0f - MALICIOUS_ATTITUDE_GYRO_WEIGHT;
  maliciousRollDeg =
      MALICIOUS_ATTITUDE_GYRO_WEIGHT *
          (maliciousRollDeg + gyroRollDeg * dt) +
      accelWeight * accelRollDeg;
  maliciousPitchDeg =
      MALICIOUS_ATTITUDE_GYRO_WEIGHT *
          (maliciousPitchDeg + gyroPitchDeg * dt) +
      accelWeight * accelPitchDeg;
}

bool configureMaliciousMpuInterrupt() {
  lastMpuInitAttemptMs = millis();
  Wire.beginTransmission(MALICIOUS_MPU_ADDR);
  if (Wire.endTransmission() != 0 ||
      !writeMaliciousMpuRegister(0x6B, 0x00) || // wake
      !writeMaliciousMpuRegister(0x19, 9) ||    // 100 Hz sample rate
      !writeMaliciousMpuRegister(0x1A, 0x04) || // 20 Hz low-pass filter
      !writeMaliciousMpuRegister(0x1B, 0x08) || // gyro +/-500 dps
      !writeMaliciousMpuRegister(0x1C, 0x08) || // accel +/-4 g
      !writeMaliciousMpuRegister(0x37, 0x00) || // INT active-high, push-pull
      !writeMaliciousMpuRegister(0x38, 0x01)) { // data-ready interrupt enable
    maliciousMpuConfigured = false;
    maliciousMpuHealthy = false;
    return false;
  }

  pinMode(MALICIOUS_MPU_INT_PIN, INPUT);
  detachInterrupt(digitalPinToInterrupt(MALICIOUS_MPU_INT_PIN));
  maliciousMpuDataReadyCount = 0;
  lastMpuDataReadyCount = 0;
  attachInterrupt(digitalPinToInterrupt(MALICIOUS_MPU_INT_PIN),
                  onMaliciousMpuDataReady, RISING);
  maliciousMpuConfigured = true;
  int16_t ax, ay, az, gx, gy, gz;
  maliciousMpuHealthy = readMaliciousMpuSample(ax, ay, az, gx, gy, gz);
  maliciousMpuFailures = maliciousMpuHealthy ? 0 : 1;
  lastMpuPollMs = millis();
  return maliciousMpuHealthy;
}

void serviceMaliciousMpu(uint32_t nowMs) {
  if (!maliciousMpuConfigured) {
    if (nowMs - lastMpuInitAttemptMs >= MALICIOUS_MPU_RETRY_MS) {
      if (configureMaliciousMpuInterrupt()) {
        calibrateMaliciousMpu();
      }
    }
    return;
  }

  const uint32_t interruptCount = maliciousMpuDataReadyCount;
  const bool dataReady = interruptCount != lastMpuDataReadyCount ||
                         nowMs - lastMpuPollMs >=
                             MALICIOUS_MPU_INTERRUPT_FALLBACK_MS;
  if (!dataReady) {
    return;
  }
  lastMpuDataReadyCount = interruptCount;
  lastMpuPollMs = nowMs;
  int16_t ax, ay, az, gx, gy, gz;
  if (readMaliciousMpuSample(ax, ay, az, gx, gy, gz)) {
    updateMaliciousAttitude(ax, ay, az, gx, gy, micros());
    maliciousMpuHealthy = true;
    maliciousMpuFailures = 0;
    return;
  }
  if (maliciousMpuFailures < 255) {
    maliciousMpuFailures++;
  }
  if (maliciousMpuFailures >= MALICIOUS_MPU_FAILURE_LIMIT) {
    maliciousMpuHealthy = false;
    maliciousMpuConfigured = false;
  }
}

bool configureMaliciousTof() {
  lastTofInitAttemptMs = millis();
  bool ready = maliciousTof.begin(
      MALICIOUS_TOF_ADDR, false, &Wire,
      Adafruit_VL53L0X::VL53L0X_SENSE_LONG_RANGE);
  Wire.setClock(400000);
  Wire.setTimeOut(20);
  if (ready) {
    ready = maliciousTof.startRangeContinuous(MALICIOUS_TOF_PERIOD_MS);
  }
  maliciousTofConfigured = ready;
  maliciousTofHealthy = false;
  maliciousTofFailures = 0;
  maliciousTofStatus = ready ? MALICIOUS_TOF_STATUS_NO_SAMPLE
                             : MALICIOUS_TOF_STATUS_IO_ERROR;
  return ready;
}

void updateMaliciousTofAge(uint32_t nowMs, uint8_t failureStatus) {
  if (lastTofValidMs != 0 && nowMs - lastTofValidMs <= MALICIOUS_TOF_HOLD_MS) {
    maliciousTofHealthy = true;
    maliciousTofStatus = MALICIOUS_TOF_STATUS_HELD;
  } else {
    maliciousTofHealthy = false;
    maliciousTofStatus = lastTofValidMs != 0 &&
                                 nowMs - lastTofValidMs > MALICIOUS_TOF_STALE_MS
                             ? MALICIOUS_TOF_STATUS_STALE
                             : failureStatus;
  }
}

void serviceMaliciousTof(uint32_t nowMs) {
  if (!maliciousTofConfigured) {
    updateMaliciousTofAge(nowMs, MALICIOUS_TOF_STATUS_IO_ERROR);
    if (nowMs - lastTofInitAttemptMs >= MALICIOUS_TOF_RETRY_MS) {
      configureMaliciousTof();
    }
    return;
  }
  if (nowMs - lastTofPollMs < MALICIOUS_TOF_POLL_MS) {
    updateMaliciousTofAge(nowMs, maliciousTofStatus);
    return;
  }
  lastTofPollMs = nowMs;

  const bool rangeComplete = maliciousTof.isRangeComplete();
  if (maliciousTof.Status != VL53L0X_ERROR_NONE) {
    if (++maliciousTofFailures >= MALICIOUS_TOF_FAILURE_LIMIT) {
      maliciousTofConfigured = false;
    }
    updateMaliciousTofAge(nowMs, MALICIOUS_TOF_STATUS_IO_ERROR);
    return;
  }
  if (!rangeComplete) {
    updateMaliciousTofAge(nowMs, maliciousTofStatus);
    return;
  }

  const uint16_t rangeMm = maliciousTof.readRangeResult();
  const uint8_t rangeStatus = maliciousTof.readRangeStatus();
  lastTofSampleMs = nowMs;
  if (maliciousTof.Status != VL53L0X_ERROR_NONE) {
    if (++maliciousTofFailures >= MALICIOUS_TOF_FAILURE_LIMIT) {
      maliciousTofConfigured = false;
    }
    updateMaliciousTofAge(nowMs, MALICIOUS_TOF_STATUS_IO_ERROR);
    return;
  }

  maliciousTofFailures = 0;
  if (rangeStatus == 0 && rangeMm > 0 && rangeMm <= 2000) {
    const float rawCm = rangeMm * 0.1f;
    if (maliciousRangeFilteredCm < 0.0f) {
      maliciousRangeFilteredCm = rawCm;
    } else {
      maliciousRangeFilteredCm += (rawCm - maliciousRangeFilteredCm) * 0.45f;
    }
    maliciousRangeCm = (int16_t)roundf(maliciousRangeFilteredCm);
    lastTofValidMs = nowMs;
    maliciousTofHealthy = true;
    maliciousTofStatus = 0;
  } else {
    updateMaliciousTofAge(nowMs, rangeStatus);
  }
}

void sendTelemetry() {
  SaTelemetryPacket packet = {};
  saFillHeader(packet.h, SA_PKT_TELEMETRY, SA_ROLE_ATTACKER, seqNo++, 0,
               telemetryCounter++);
  packet.uptimeMs = millis();
  packet.lastCommandCounter = groundCounterLast;
  packet.rollDeg10 = maliciousMpuHealthy && maliciousAttitudeCalibrated
                         ? (int16_t)roundf(maliciousRollDeg * 10.0f)
                         : 0;
  packet.pitchDeg10 = maliciousMpuHealthy && maliciousAttitudeCalibrated
                          ? (int16_t)roundf(maliciousPitchDeg * 10.0f)
                          : 0;
  packet.altitudeCm = maliciousRangeCm;
  packet.authenticated = lastGroundPacketMs != 0 &&
                                 millis() - lastGroundPacketMs <= SA_COMMAND_TIMEOUT_MS
                             ? 1
                             : 0;
  packet.lastReject = 0;
  packet.mpuOk = maliciousMpuHealthy ? 1 : 0;
  packet.tofOk = maliciousTofHealthy ? 1 : 0;
  packet.motorOutputEnabled = 0;
  packet.tofStatus = maliciousTofStatus;
  packet.kGlLatencyMs = SA_LATENCY_UNAVAILABLE_MS;
  packet.kLfLatencyMs = SA_LATENCY_UNAVAILABLE_MS;
  saSignPacket(packet, ATTACK_CONTROL_PSK);
  saSendPacket(GROUND_MAC, packet);
}

void processFrame(const SaRxFrame &frame) {
  if (frame.len < sizeof(SaHeader)) {
    return;
  }
  SaHeader h;
  memcpy(&h, frame.data, sizeof(h));
  if (h.type == SA_PKT_COMMAND) {
    handleGroundControl(frame.mac, frame.data, frame.len);
  }
}

void serviceRxQueue(uint8_t budget, uint32_t budgetUs) {
  uint32_t startedUs = micros();
  SaRxFrame frame;
  for (uint8_t i = 0; i < budget && rxQueue.pop(frame); ++i) {
    processFrame(frame);
    if (budgetUs > 0 && (uint32_t)(micros() - startedUs) >= budgetUs) {
      break;
    }
  }
}

#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  rxQueue.push(info->src_addr, data, len);
}
#else
void onDataRecv(const uint8_t *mac, const uint8_t *data, int len) {
  rxQueue.push(mac, data, len);
}
#endif

void setup() {
  Serial.begin(SA_SERIAL_BAUD);
  delay(300);

  Wire.begin(MALICIOUS_I2C_SDA, MALICIOUS_I2C_SCL);
  Wire.setClock(400000);
  Wire.setTimeOut(20);
  bool mpuReady = configureMaliciousMpuInterrupt();
  if (mpuReady) {
    mpuReady = calibrateMaliciousMpu();
  }
  const bool tofReady = configureMaliciousTof();
  Serial.print("{\"node\":\"malicious\",\"event\":\"sensor_init\",\"mpu_ok\":");
  Serial.print(mpuReady ? "true" : "false");
  Serial.print(",\"mpu_mode\":\"data_ready_interrupt\",\"mpu_int_gpio\":");
  Serial.print(MALICIOUS_MPU_INT_PIN);
  Serial.print(",\"tof_ok\":");
  Serial.print(tofReady ? "true" : "false");
  Serial.println("}");

  if (!saInitRadio("malicious")) {
    return;
  }
  saAddPeer(GROUND_MAC);
  saAddPeer(LEADER_MAC);
  saAddPeer(FOLLOWER_MAC);
  esp_now_register_recv_cb(onDataRecv);
  logEvent("ready");
}

void loop() {
  serviceRxQueue(1, SA_RX_SERVICE_BUDGET_US);

  uint32_t now = millis();
  serviceMaliciousMpu(now);
  serviceMaliciousTof(now);
  if (burstUntilMs != 0 && now > burstUntilMs) {
    stopBurst();
  }

  if (burstUntilMs != 0 && now - lastBurstMs >= 80) {
    lastBurstMs = now;
    sendUnauthorizedCommand();
  }

  if (now - lastTelemetryMs >= SA_TELEMETRY_PERIOD_MS) {
    lastTelemetryMs = now;
    sendTelemetry();
  }
}
