#define QC_ENABLE_MOTORS 1
#include <Adafruit_VL53L0X.h>
#include "../common/swarmauth_common.h"
#include "../common/quad_control.h"

// Board 1: leader drone.
// Replace both MACs with the addresses printed by the ground bridge and follower.
const uint8_t GROUND_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
const uint8_t FOLLOWER_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x03};

// Same as ground_bridge.ino.
const uint8_t GROUND_PSK[SA_KEY_LEN] = {
  0x31, 0x06, 0x19, 0xA2, 0xC8, 0x45, 0x83, 0xB7,
  0xD1, 0x6E, 0x76, 0x90, 0x22, 0xBA, 0x45, 0x01,
  0x8C, 0xD2, 0x5E, 0xB3, 0x01, 0xAE, 0x42, 0xC0,
  0x77, 0x18, 0x51, 0xEA, 0x3D, 0xA7, 0x91, 0x04
};

// Same as follower_drone.ino. The malicious node intentionally does not know this key.
const uint8_t PAIR_PSK[SA_KEY_LEN] = {
  0x91, 0x21, 0x4B, 0x7C, 0xA4, 0x7D, 0xB2, 0x0F,
  0xEE, 0x10, 0xC3, 0x55, 0x64, 0xC9, 0x42, 0xD8,
  0x2A, 0x9E, 0x03, 0x7B, 0x44, 0x18, 0xF1, 0x6C,
  0x0B, 0xAD, 0x99, 0x70, 0x13, 0x5E, 0xC0, 0x31
};

SaRxQueue rxQueue;
QuadController quad;
QuadCommand localCommand;
QuadCommand followerCommand;

uint8_t leaderMac[6] = {};
uint8_t activeGroundMac[6] = {};
uint8_t groundNonce[SA_NONCE_LEN] = {};
uint8_t groundLeaderNonce[SA_NONCE_LEN] = {};
uint8_t groundSessionKey[SA_KEY_LEN] = {};
uint8_t leaderNonce[SA_NONCE_LEN] = {};
uint8_t followerNonce[SA_NONCE_LEN] = {};
uint8_t sessionKey[SA_KEY_LEN] = {};

uint32_t seqNo = 1;
uint32_t groundSessionId = 0;
uint32_t sessionId = 0;
uint32_t groundCounterLast = 0;
uint32_t followerCommandCounter = 1;
uint32_t followerTelemetryCounterLast = 0;
uint32_t groundTelemetryCounter = 1;
uint32_t lastGroundHelloMs = 0;
uint32_t lastGroundSessionTxMs = 0;
uint32_t lastFollowerSessionTxMs = 0;
uint32_t followerSessionStartedMs = 0;
uint32_t lastGroundLinkDiagMs = 0;
uint32_t lastHelloMs = 0;
uint32_t lastGroundCommandMs = 0;
uint32_t lastFollowerCommandMs = 0;
uint32_t lastGroundTelemetryMs = 0;
uint32_t lastBeaconMs = 0;
uint32_t lastFollowerHeartbeatMs = 0;
uint32_t lastRejectReportMs = 0;
uint32_t blockedAttackCount = 0;

struct LiveLatencyProbe {
  uint32_t counter;
  uint32_t sentMs;
};

static const uint8_t K_LF_PROBE_COUNT = 32;
LiveLatencyProbe kLfProbes[K_LF_PROBE_COUNT] = {};
uint8_t nextKLfProbe = 0;
uint32_t lastKLfAckCounter = 0;
uint16_t kLfLiveLatencyMs = SA_LATENCY_UNAVAILABLE_MS;

bool followerAuthenticated = false;
bool waitingForFollowerAuth = false;
bool groundAuthenticated = false;
bool waitingForGroundAuth = false;
bool groundSessionPending = false;
bool followerSessionPending = false;
uint8_t lastRejectCode = 0;

volatile uint32_t espNowTxSuccess = 0;
volatile uint32_t espNowTxFailure = 0;
uint32_t groundHelloQueued = 0;
uint32_t groundHelloQueueFailed = 0;

SaCommandPacket lastFollowerSignedCommand = {};
bool haveLastFollowerSignedCommand = false;
SaCommandPacket pendingFollowerReplay = {};
bool followerReplayPending = false;
uint32_t followerReplayMarkerMs = 0;

static const uint32_t FLIGHT_PERIOD_US = 4000;
// Handshake traffic only. This does not run while the ground link is active.
static const uint32_t GROUND_SESSION_RETRY_MS = 150;
static const uint32_t FOLLOWER_SESSION_RETRY_MS = 150;
static const uint32_t FOLLOWER_SESSION_TIMEOUT_MS = 2500;
// The follower is optional. Retry slowly when it is absent so its discovery
// packets cannot contend with ground control or the flight loop.
static const uint32_t FOLLOWER_AUTH_RETRY_MS = 2000;
static const uint32_t FOLLOWER_HEARTBEAT_MS = 500;
static const uint32_t LINK_LOSS_TRIGGER_MS = SA_COMMAND_TIMEOUT_MS - 80;
static const uint32_t FAILSAFE_HOLD_MS = 700;
static const uint32_t FAILSAFE_STEP_MS = 100;
static const uint32_t FAILSAFE_MAX_MS = 15000;
static const uint32_t FAILSAFE_LANDED_CONFIRM_MS = 350;
static const uint32_t FAILSAFE_ZERO_RAMP_MS = 500;
static const int16_t FAILSAFE_LANDED_CM = 7;
static const int16_t FAILSAFE_TARGET_MIN_CM = 10;
static const int16_t FAILSAFE_TOF_THROTTLE_STEP = 8;
static const int16_t FAILSAFE_BLIND_THROTTLE_STEP = 16;
uint32_t lastFlightUs = 0;
bool failsafeLandingActive = false;
bool failsafeLandedLatched = false;
uint32_t failsafeStartedMs = 0;
uint32_t lastFailsafeStepMs = 0;
uint32_t failsafeNearGroundSinceMs = 0;
uint32_t failsafeThrottleZeroSinceMs = 0;
QuadCommand failsafeCommand;

void resetKLfLatency() {
  memset(kLfProbes, 0, sizeof(kLfProbes));
  nextKLfProbe = 0;
  lastKLfAckCounter = 0;
  kLfLiveLatencyMs = SA_LATENCY_UNAVAILABLE_MS;
}

void recordKLfProbe(uint32_t counter, uint32_t sentMs) {
  kLfProbes[nextKLfProbe].counter = counter;
  kLfProbes[nextKLfProbe].sentMs = sentMs;
  nextKLfProbe = (nextKLfProbe + 1) % K_LF_PROBE_COUNT;
}

void updateKLfLatency(uint32_t acknowledgedCounter, uint32_t receivedMs) {
  if (acknowledgedCounter == 0 || acknowledgedCounter == lastKLfAckCounter) {
    return;
  }
  for (uint8_t i = 0; i < K_LF_PROBE_COUNT; ++i) {
    if (kLfProbes[i].counter != acknowledgedCounter) {
      continue;
    }
    kLfLiveLatencyMs = saMeasuredLatencyMs(kLfProbes[i].sentMs, receivedMs);
    lastKLfAckCounter = acknowledgedCounter;
    return;
  }
}

void learnGroundMac(const uint8_t mac[6]) {
  if (saMacEquals(activeGroundMac, mac)) {
    return;
  }
  memcpy(activeGroundMac, mac, 6);
  saAddPeer(activeGroundMac);
}

void sendBeacon() {
  SaBeaconPacket packet = {};
  saFillHeader(packet.h, SA_PKT_BEACON, SA_ROLE_LEADER, seqNo++, 0, 0);
  packet.uptimeMs = millis();
  memcpy(packet.mac, leaderMac, 6);
  strncpy(packet.nodeName, "leader_drone", sizeof(packet.nodeName) - 1);
  saSignPacket(packet, GROUND_PSK);
  saSendPacket(SA_BROADCAST_MAC, packet);
}

void sendFollowerHeartbeat() {
  if (!followerAuthenticated || sessionId == 0) {
    return;
  }

  SaBeaconPacket packet = {};
  saFillHeader(packet.h, SA_PKT_BEACON, SA_ROLE_LEADER, seqNo++, sessionId,
               followerCommandCounter++);
  packet.uptimeMs = millis();
  memcpy(packet.mac, leaderMac, 6);
  strncpy(packet.nodeName, "leader_lease", sizeof(packet.nodeName) - 1);
  saSignPacket(packet, sessionKey);
  if (saSendPacket(FOLLOWER_MAC, packet)) {
    recordKLfProbe(packet.h.counter, packet.uptimeMs);
  }
}

const uint8_t *groundTxKey() {
  return groundAuthenticated ? groundSessionKey : GROUND_PSK;
}

uint32_t groundTxSession() {
  return groundAuthenticated ? groundSessionId : 0;
}

void beginGroundAuth() {
  if (groundSessionPending) {
    // A nudge or retry can cross the session packet in flight. Keep the
    // established nonce pair and retransmit the same session instead of
    // starting a competing handshake.
    sendGroundSession();
    return;
  }

  SaHelloPacket packet = {};
  if (!waitingForGroundAuth) {
    // Generate a challenge once. Retries must reuse it so a delayed but valid
    // AUTH_REPLY cannot be mistaken for a replay of an older handshake.
    saRandomBytes(groundLeaderNonce, SA_NONCE_LEN);
    groundAuthenticated = false;
    waitingForGroundAuth = true;
    groundSessionId = 0;
    groundCounterLast = 0;
  }
  saFillHeader(packet.h, SA_PKT_HELLO, SA_ROLE_LEADER, seqNo++, 0, 0);
  memcpy(packet.leaderNonce, groundLeaderNonce, SA_NONCE_LEN);
  saSignPacket(packet, GROUND_PSK);

  lastGroundHelloMs = millis();

  // The ground bridge has a known MAC, so use one direct packet per attempt.
  // This is more reliable than broadcast on the ESP32-C3 and avoids duplicate
  // nonce challenges arriving at the ground bridge.
  if (saSendPacket(activeGroundMac, packet)) {
    groundHelloQueued++;
  } else {
    groundHelloQueueFailed++;
  }
}

void sendGroundSession() {
  if (!groundSessionPending || groundSessionId == 0) {
    return;
  }

  SaSessionPacket packet = {};
  saFillHeader(packet.h, SA_PKT_SESSION, SA_ROLE_LEADER, seqNo++, groundSessionId, 0);
  memcpy(packet.leaderNonce, groundLeaderNonce, SA_NONCE_LEN);
  memcpy(packet.followerNonce, groundNonce, SA_NONCE_LEN);
  saSignPacket(packet, GROUND_PSK);

  saSendPacket(activeGroundMac, packet);
  lastGroundSessionTxMs = millis();
}

void finishGroundAuth(const uint8_t groundMacFromReply[6]) {
  do {
    groundSessionId = esp_random();
  } while (groundSessionId == 0);

  saDeriveGroundSessionKey(groundSessionKey, GROUND_PSK, groundNonce,
                           groundLeaderNonce, groundMacFromReply, leaderMac,
                           groundSessionId);

  // The leader is not connected until the ground bridge proves that it
  // derived the same session key by acknowledging this packet.
  groundAuthenticated = false;
  waitingForGroundAuth = false;
  groundSessionPending = true;
  groundCounterLast = 0;
  groundTelemetryCounter = 1;
  sendGroundSession();
}

void sendRejectToGround(uint8_t rejectedType, uint8_t code, uint32_t seenCounter,
                        const uint8_t offenderMac[6]) {
  lastRejectCode = code;
  blockedAttackCount++;

  uint32_t now = millis();
  if (now - lastRejectReportMs < SA_REJECT_REPORT_PERIOD_MS) {
    return;
  }
  lastRejectReportMs = now;

  SaRejectPacket packet = {};
  saFillHeader(packet.h, SA_PKT_REJECT, SA_ROLE_LEADER, seqNo++, groundTxSession(),
               groundTelemetryCounter++);
  packet.rejectedType = rejectedType;
  packet.code = code;
  packet.seenCounter = seenCounter;
  memcpy(packet.offenderMac, offenderMac, 6);
  saSignPacket(packet, groundTxKey());
  saSendPacket(activeGroundMac, packet);
}

void beginFollowerAuth() {
  SaHelloPacket packet = {};
  saRandomBytes(leaderNonce, SA_NONCE_LEN);
  saFillHeader(packet.h, SA_PKT_HELLO, SA_ROLE_LEADER, seqNo++, 0, 0);
  memcpy(packet.leaderNonce, leaderNonce, SA_NONCE_LEN);
  saSignPacket(packet, PAIR_PSK);

  followerAuthenticated = false;
  waitingForFollowerAuth = true;
  followerSessionPending = false;
  sessionId = 0;
  followerTelemetryCounterLast = 0;
  followerCommandCounter = 1;
  followerReplayPending = false;
  resetKLfLatency();
  lastHelloMs = millis();
  // The follower MAC is fixed for this physical three-drone prototype. Direct
  // discovery avoids broadcast delivery variance on ESP32-C3.
  saSendPacket(FOLLOWER_MAC, packet);
}

void sendFollowerSession() {
  if (!followerSessionPending || sessionId == 0) {
    return;
  }
  SaSessionPacket packet = {};
  saFillHeader(packet.h, SA_PKT_SESSION, SA_ROLE_LEADER, seqNo++, sessionId, 0);
  memcpy(packet.leaderNonce, leaderNonce, SA_NONCE_LEN);
  memcpy(packet.followerNonce, followerNonce, SA_NONCE_LEN);
  saSignPacket(packet, PAIR_PSK);

  saSendPacket(FOLLOWER_MAC, packet);
  lastFollowerSessionTxMs = millis();
}

void finishFollowerAuth() {
  do {
    sessionId = esp_random();
  } while (sessionId == 0);

  saDeriveSessionKey(sessionKey, PAIR_PSK, leaderNonce, followerNonce,
                     leaderMac, FOLLOWER_MAC, sessionId);

  // Wait until the follower proves possession of the derived session key.
  followerAuthenticated = false;
  waitingForFollowerAuth = false;
  followerSessionPending = true;
  followerSessionStartedMs = millis();
  followerTelemetryCounterLast = 0;
  lastRejectCode = 0;
  sendFollowerSession();
}

void sendFollowerCommand(bool forceDisarm = false) {
  if (!followerAuthenticated) {
    return;
  }

  SaCommandPacket packet = {};
  saFillHeader(packet.h, SA_PKT_COMMAND, SA_ROLE_LEADER, seqNo++, sessionId,
               followerCommandCounter++);
  packet.sentMs = millis();
  packet.throttle = forceDisarm ? 0 : followerCommand.throttle;
  packet.rollDeg10 = followerCommand.rollDeg10;
  packet.pitchDeg10 = followerCommand.pitchDeg10;
  packet.yawDeg10 = followerCommand.yawDeg10;
  packet.altitudeCm = followerCommand.altitudeCm;
  packet.armed = forceDisarm ? 0 : (followerCommand.armed ? 1 : 0);
  packet.mode = saBuildCommandMode(followerCommand.altitudeHold,
                                   SA_TARGET_FOLLOWER);
  saSignPacket(packet, sessionKey);

  if (saSendPacket(FOLLOWER_MAC, packet)) {
    recordKLfProbe(packet.h.counter, packet.sentMs);
    memcpy(&lastFollowerSignedCommand, &packet, sizeof(packet));
    haveLastFollowerSignedCommand = true;
  }
}

void replayLastFollowerCommand() {
  if (!followerAuthenticated || !haveLastFollowerSignedCommand) {
    return;
  }

  // First send a fresh, authenticated no-op marker. The follower uses this
  // marker to distinguish the user-triggered replay demonstration from normal
  // ESP-NOW retransmissions or out-of-order delivery. Keep a separate copy so
  // subsequent live commands cannot replace the packet being demonstrated.
  SaCommandPacket marker = {};
  saFillHeader(marker.h, SA_PKT_COMMAND, SA_ROLE_LEADER, seqNo++, sessionId,
               followerCommandCounter++);
  marker.sentMs = millis();
  marker.throttle = followerCommand.throttle;
  marker.rollDeg10 = followerCommand.rollDeg10;
  marker.pitchDeg10 = followerCommand.pitchDeg10;
  marker.yawDeg10 = followerCommand.yawDeg10;
  marker.altitudeCm = followerCommand.altitudeCm;
  marker.armed = followerCommand.armed ? 1 : 0;
  marker.mode = saBuildCommandMode(followerCommand.altitudeHold,
                                   SA_TARGET_FOLLOWER) |
                SA_MODE_REPLAY_PROBE;
  saSignPacket(marker, sessionKey);

  if (saSendPacket(FOLLOWER_MAC, marker)) {
    recordKLfProbe(marker.h.counter, marker.sentMs);
    memcpy(&pendingFollowerReplay, &lastFollowerSignedCommand,
           sizeof(pendingFollowerReplay));
    followerReplayPending = true;
    followerReplayMarkerMs = millis();
  }
}

void cancelFailsafeLanding() {
  failsafeLandingActive = false;
  failsafeNearGroundSinceMs = 0;
  failsafeThrottleZeroSinceMs = 0;
}

void serviceFailsafeLanding(uint32_t nowMs) {
  if (!localCommand.armed) {
    cancelFailsafeLanding();
    return;
  }
  if (!failsafeLandingActive && nowMs - lastGroundCommandMs < LINK_LOSS_TRIGGER_MS) {
    return;
  }

  const QuadTelemetry &q = quad.telemetry();
  if (!failsafeLandingActive) {
    failsafeLandingActive = true;
    failsafeStartedMs = nowMs;
    lastFailsafeStepMs = nowMs;
    failsafeCommand = localCommand;
    failsafeCommand.rollDeg10 = 0;
    failsafeCommand.pitchDeg10 = 0;
    failsafeCommand.yawDeg10 = 0;
    if (q.tofOk && q.altitudeCm > 0) {
      failsafeCommand.altitudeCm = q.altitudeCm;
      failsafeCommand.altitudeHold = true;
    }
    Serial.println("{\"node\":\"leader_drone\",\"event\":\"failsafe_landing_started\"}");
  }

  const uint32_t elapsed = nowMs - failsafeStartedMs;
  const bool confirmedNearGround = elapsed >= FAILSAFE_HOLD_MS &&
                                   q.tofOk && q.tofStatus == 0 &&
                                   q.altitudeCm >= 0 &&
                                   q.altitudeCm <= FAILSAFE_LANDED_CM;
  if (confirmedNearGround) {
    if (failsafeNearGroundSinceMs == 0) {
      failsafeNearGroundSinceMs = nowMs;
    }
  } else {
    failsafeNearGroundSinceMs = 0;
  }

  if (failsafeNearGroundSinceMs != 0 &&
      nowMs - failsafeNearGroundSinceMs >= FAILSAFE_LANDED_CONFIRM_MS) {
    localCommand.armed = false;
    localCommand.throttle = 0;
    failsafeLandedLatched = true;
    quad.disarm();
    cancelFailsafeLanding();
    Serial.println("{\"node\":\"leader_drone\",\"event\":\"failsafe_landed_disarmed\"}");
    return;
  }

  if (elapsed >= FAILSAFE_HOLD_MS && nowMs - lastFailsafeStepMs >= FAILSAFE_STEP_MS) {
    lastFailsafeStepMs = nowMs;
    if (q.tofOk && q.altitudeCm >= 0) {
      failsafeCommand.altitudeHold = true;
      failsafeCommand.altitudeCm = max(FAILSAFE_TARGET_MIN_CM,
                                       (int16_t)(failsafeCommand.altitudeCm - 2));
      failsafeCommand.throttle = max(
          (int16_t)0,
          (int16_t)(failsafeCommand.throttle - FAILSAFE_TOF_THROTTLE_STEP));
    } else {
      failsafeCommand.altitudeHold = false;
      failsafeCommand.throttle = max(
          (int16_t)0,
          (int16_t)(failsafeCommand.throttle - FAILSAFE_BLIND_THROTTLE_STEP));
    }
  }

  if (elapsed >= FAILSAFE_MAX_MS) {
    failsafeCommand.altitudeHold = false;
    failsafeCommand.throttle = 0;
  }
  if (failsafeCommand.throttle == 0 && elapsed >= FAILSAFE_HOLD_MS) {
    if (failsafeThrottleZeroSinceMs == 0) {
      failsafeThrottleZeroSinceMs = nowMs;
    } else if (nowMs - failsafeThrottleZeroSinceMs >= FAILSAFE_ZERO_RAMP_MS) {
      localCommand.armed = false;
      localCommand.throttle = 0;
      failsafeLandedLatched = true;
      quad.disarm();
      cancelFailsafeLanding();
      Serial.println("{\"node\":\"leader_drone\",\"event\":\"failsafe_zero_throttle_disarmed\"}");
      return;
    }
  } else {
    failsafeThrottleZeroSinceMs = 0;
  }
  quad.setCommand(failsafeCommand);
}

void sendLeaderTelemetry() {
  if (!groundAuthenticated) {
    return;
  }

  const QuadTelemetry &q = quad.telemetry();
  SaTelemetryPacket packet = {};
  saFillHeader(packet.h, SA_PKT_TELEMETRY, SA_ROLE_LEADER, seqNo++, groundSessionId,
               groundTelemetryCounter++);
  packet.uptimeMs = millis();
  packet.lastCommandCounter = groundCounterLast;
  packet.rollDeg10 = q.rollDeg10;
  packet.pitchDeg10 = q.pitchDeg10;
  packet.yawRateDeg10 = q.yawRateDeg10;
  packet.altitudeCm = q.altitudeCm;
  packet.batteryMv = q.batteryMv;
  memcpy(packet.motorDuty, q.motorDuty, sizeof(packet.motorDuty));
  packet.authenticated = followerAuthenticated ? 1 : 0;
  packet.lastReject = lastRejectCode;
  packet.mpuOk = q.mpuOk ? 1 : 0;
  packet.tofOk = q.tofOk ? 1 : 0;
  packet.motorOutputEnabled = q.outputEnabled ? 1 : 0;
  packet.tofStatus = q.tofStatus;
  packet.kGlLatencyMs = SA_LATENCY_UNAVAILABLE_MS;
  packet.kLfLatencyMs = kLfLiveLatencyMs;
  saSignPacket(packet, groundSessionKey);
  saSendPacket(activeGroundMac, packet);
}

void relayFollowerTelemetry(const SaTelemetryPacket &source) {
  if (!groundAuthenticated) {
    return;
  }

  SaTelemetryPacket packet = source;
  packet.kGlLatencyMs = SA_LATENCY_UNAVAILABLE_MS;
  packet.kLfLatencyMs = kLfLiveLatencyMs;
  saFillHeader(packet.h, SA_PKT_TELEMETRY, SA_ROLE_FOLLOWER, seqNo++, groundSessionId,
               groundTelemetryCounter++);
  saSignPacket(packet, groundSessionKey);
  saSendPacket(activeGroundMac, packet);
}

void handleGroundAuthReply(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaAuthReplyPacket)) {
    sendRejectToGround(SA_PKT_AUTH_REPLY, SA_REJECT_BAD_LENGTH, 0, mac);
    return;
  }

  SaAuthReplyPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_AUTH_REPLY) ||
      packet.h.fromRole != SA_ROLE_GROUND) {
    sendRejectToGround(SA_PKT_AUTH_REPLY, SA_REJECT_BAD_HEADER, packet.h.counter, mac);
    return;
  }
  if (!saVerifyPacket(packet, GROUND_PSK)) {
    sendRejectToGround(SA_PKT_AUTH_REPLY, SA_REJECT_BAD_TAG, packet.h.counter, mac);
    return;
  }
  if (!waitingForGroundAuth && !groundSessionPending) {
    return;
  }
  if (memcmp(packet.leaderNonce, groundLeaderNonce, SA_NONCE_LEN) != 0) {
    // This is normally a delayed reply from the challenge that was active
    // immediately before a board restart. It cannot advance the current
    // handshake, but it is not evidence that the legitimate ground board is
    // attacking us.
    return;
  }

  if (groundSessionPending) {
    // A duplicate reply is harmless; keep retrying the original session.
    if (memcmp(packet.followerNonce, groundNonce, SA_NONCE_LEN) == 0) {
      sendGroundSession();
    }
    return;
  }
  if (!waitingForGroundAuth) {
    return;
  }

  learnGroundMac(mac);
  memcpy(groundNonce, packet.followerNonce, SA_NONCE_LEN);
  finishGroundAuth(mac);
}

void handleGroundSessionAck(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaSessionPacket) || !groundSessionPending ||
      !saMacEquals(mac, activeGroundMac)) {
    return;
  }

  SaSessionPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_SESSION) ||
      packet.h.fromRole != SA_ROLE_GROUND ||
      packet.h.session != groundSessionId ||
      memcmp(packet.leaderNonce, groundLeaderNonce, SA_NONCE_LEN) != 0 ||
      memcmp(packet.followerNonce, groundNonce, SA_NONCE_LEN) != 0 ||
      !saVerifyPacket(packet, groundSessionKey)) {
    return;
  }

  groundAuthenticated = true;
  waitingForGroundAuth = false;
  groundSessionPending = false;
  groundCounterLast = 0;
}

void handleGroundHelloNudge(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaHelloPacket)) {
    sendRejectToGround(SA_PKT_HELLO, SA_REJECT_BAD_LENGTH, 0, mac);
    return;
  }

  SaHelloPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_HELLO) ||
      packet.h.fromRole != SA_ROLE_GROUND) {
    sendRejectToGround(SA_PKT_HELLO, SA_REJECT_BAD_HEADER, packet.h.counter, mac);
    return;
  }
  if (!saVerifyPacket(packet, GROUND_PSK)) {
    sendRejectToGround(SA_PKT_HELLO, SA_REJECT_BAD_TAG, packet.h.counter, mac);
    return;
  }

  learnGroundMac(mac);
  beginGroundAuth();
}

void handleGroundCommand(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaCommandPacket)) {
    sendRejectToGround(SA_PKT_COMMAND, SA_REJECT_BAD_LENGTH, 0, mac);
    return;
  }
  SaCommandPacket packet;
  memcpy(&packet, data, sizeof(packet));

  if (!saHeaderLooksValid(packet.h, SA_PKT_COMMAND) ||
      packet.h.fromRole != SA_ROLE_GROUND) {
    sendRejectToGround(SA_PKT_COMMAND, SA_REJECT_BAD_HEADER, packet.h.counter, mac);
    return;
  }
  if (!groundAuthenticated || packet.h.session != groundSessionId) {
    sendRejectToGround(SA_PKT_COMMAND, SA_REJECT_BAD_SESSION, packet.h.counter, mac);
    return;
  }
  if (!saVerifyPacket(packet, groundSessionKey)) {
    sendRejectToGround(SA_PKT_COMMAND, SA_REJECT_BAD_TAG, packet.h.counter, mac);
    return;
  }
  learnGroundMac(mac);

  if (packet.h.counter <= groundCounterLast) {
    // A valid HMAC plus a stale counter is commonly a late ESP-NOW retry, not
    // proof that the trusted ground bridge is attacking. Keep replay
    // protection by dropping it, but do not create a false security alert.
    return;
  }

  groundCounterLast = packet.h.counter;
  bool reauthRequested = (packet.h.flags & SA_CMD_FLAG_REAUTH) != 0;
  uint8_t target = saCommandTarget(packet.mode);
  if (target != SA_TARGET_LEADER && target != SA_TARGET_FOLLOWER) {
    sendRejectToGround(SA_PKT_COMMAND, SA_REJECT_BAD_HEADER, packet.h.counter, mac);
    return;
  }

  if (reauthRequested) {
    beginFollowerAuth();
  }
  if (packet.h.flags & SA_CMD_FLAG_REPLAY_LAST) {
    replayLastFollowerCommand();
  }

  if (packet.h.flags & SA_CMD_FLAG_MOTOR_TEST) {
    if (target != SA_TARGET_LEADER) {
      sendRejectToGround(SA_PKT_COMMAND, SA_REJECT_BAD_HEADER, packet.h.counter, mac);
      return;
    }
    uint8_t motorIdx = (uint8_t)packet.rollDeg10;
    uint16_t testDuty = (uint16_t)packet.throttle;
    uint32_t duration = packet.pitchDeg10 > 0 ? (uint32_t)packet.pitchDeg10 : 1000;
    quad.testMotor(motorIdx, testDuty, duration);
  }

  if (packet.h.flags & SA_CMD_FLAG_DISARM_ALL) {
    localCommand.armed = false;
    localCommand.throttle = 0;
    followerCommand.armed = false;
    followerCommand.throttle = 0;
    failsafeLandedLatched = false;
    cancelFailsafeLanding();
    quad.disarm();
    sendFollowerCommand(true);
    return;
  }

  QuadCommand *command = target == SA_TARGET_FOLLOWER
                             ? &followerCommand
                             : &localCommand;
  command->throttle = packet.throttle;
  command->rollDeg10 = packet.rollDeg10;
  command->pitchDeg10 = packet.pitchDeg10;
  command->yawDeg10 = packet.yawDeg10;
  command->altitudeCm = packet.altitudeCm;
  bool requestedArmed = packet.armed != 0;
  if (target == SA_TARGET_LEADER) {
    if (!requestedArmed) {
      failsafeLandedLatched = false;
    }
    command->armed = requestedArmed && !failsafeLandedLatched;
  } else {
    command->armed = requestedArmed;
  }
  command->altitudeHold = (packet.mode & SA_MODE_ALTITUDE_HOLD) != 0;

  if (target == SA_TARGET_FOLLOWER) {
    lastFollowerCommandMs = millis();
    sendFollowerCommand();
  } else {
    lastGroundCommandMs = millis();
    cancelFailsafeLanding();
    quad.setCommand(localCommand);
  }
}

void handleFollowerAuthReply(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaAuthReplyPacket)) {
    sendRejectToGround(SA_PKT_AUTH_REPLY, SA_REJECT_BAD_LENGTH, 0, mac);
    return;
  }
  if (!saMacEquals(mac, FOLLOWER_MAC)) {
    sendRejectToGround(SA_PKT_AUTH_REPLY, SA_REJECT_UNKNOWN_PEER, 0, mac);
    return;
  }

  SaAuthReplyPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_AUTH_REPLY)) {
    sendRejectToGround(SA_PKT_AUTH_REPLY, SA_REJECT_BAD_HEADER, packet.h.counter, mac);
    return;
  }
  if (!saVerifyPacket(packet, PAIR_PSK)) {
    sendRejectToGround(SA_PKT_AUTH_REPLY, SA_REJECT_BAD_TAG, packet.h.counter, mac);
    return;
  }
  if (memcmp(packet.leaderNonce, leaderNonce, SA_NONCE_LEN) != 0) {
    // A delayed reply from an earlier legitimate challenge cannot advance the
    // current handshake, but it is not evidence of an attack.
    return;
  }

  if (followerSessionPending) {
    if (memcmp(packet.followerNonce, followerNonce, SA_NONCE_LEN) == 0) {
      sendFollowerSession();
    }
    return;
  }
  if (!waitingForFollowerAuth) {
    return;
  }

  memcpy(followerNonce, packet.followerNonce, SA_NONCE_LEN);
  finishFollowerAuth();
}

void handleFollowerSessionAck(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaSessionPacket) || !followerSessionPending ||
      !saMacEquals(mac, FOLLOWER_MAC)) {
    return;
  }

  SaSessionPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_SESSION) ||
      packet.h.fromRole != SA_ROLE_FOLLOWER ||
      packet.h.session != sessionId ||
      memcmp(packet.leaderNonce, leaderNonce, SA_NONCE_LEN) != 0 ||
      memcmp(packet.followerNonce, followerNonce, SA_NONCE_LEN) != 0 ||
      !saVerifyPacket(packet, sessionKey)) {
    return;
  }

  followerAuthenticated = true;
  waitingForFollowerAuth = false;
  followerSessionPending = false;
  followerSessionStartedMs = 0;
  followerTelemetryCounterLast = 0;
}

void handleFollowerTelemetry(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaTelemetryPacket)) {
    sendRejectToGround(SA_PKT_TELEMETRY, SA_REJECT_BAD_LENGTH, 0, mac);
    return;
  }
  if (!followerAuthenticated || !saMacEquals(mac, FOLLOWER_MAC)) {
    sendRejectToGround(SA_PKT_TELEMETRY, SA_REJECT_NOT_AUTHENTICATED, 0, mac);
    return;
  }

  SaTelemetryPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_TELEMETRY) ||
      packet.h.session != sessionId) {
    sendRejectToGround(SA_PKT_TELEMETRY, SA_REJECT_BAD_SESSION, packet.h.counter, mac);
    return;
  }
  if (!saVerifyPacket(packet, sessionKey)) {
    sendRejectToGround(SA_PKT_TELEMETRY, SA_REJECT_BAD_TAG, packet.h.counter, mac);
    return;
  }
  if (packet.h.counter <= followerTelemetryCounterLast) {
    // ESP-NOW can deliver an authenticated retry after a newer telemetry
    // packet. Drop the stale sample without labelling the follower an attacker.
    return;
  }

  followerTelemetryCounterLast = packet.h.counter;
  updateKLfLatency(packet.lastCommandCounter, millis());
  relayFollowerTelemetry(packet);
}

void handleFollowerReject(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaRejectPacket) || !saMacEquals(mac, FOLLOWER_MAC)) {
    sendRejectToGround(SA_PKT_REJECT, SA_REJECT_BAD_LENGTH, 0, mac);
    return;
  }

  SaRejectPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_REJECT) ||
      !saVerifyPacket(packet, PAIR_PSK)) {
    sendRejectToGround(SA_PKT_REJECT, SA_REJECT_BAD_TAG, packet.h.counter, mac);
    return;
  }

  if (packet.code == SA_REJECT_NOT_AUTHENTICATED ||
      packet.code == SA_REJECT_BAD_SESSION) {
    followerAuthenticated = false;
    followerSessionPending = false;
  }

  sendRejectToGround(packet.rejectedType, packet.code, packet.seenCounter,
                     packet.offenderMac);
}

void processFrame(const SaRxFrame &frame) {
  if (frame.len < sizeof(SaHeader)) {
    sendRejectToGround(0, SA_REJECT_BAD_LENGTH, 0, frame.mac);
    return;
  }

  SaHeader h;
  memcpy(&h, frame.data, sizeof(h));
  if (h.magic != SA_MAGIC || h.version != SA_VERSION) {
    sendRejectToGround(h.type, SA_REJECT_BAD_HEADER, h.counter, frame.mac);
    return;
  }

  switch (h.type) {
    case SA_PKT_HELLO:
      handleGroundHelloNudge(frame.mac, frame.data, frame.len);
      break;
    case SA_PKT_COMMAND:
      handleGroundCommand(frame.mac, frame.data, frame.len);
      break;
    case SA_PKT_AUTH_REPLY:
      if (h.fromRole == SA_ROLE_GROUND) {
        handleGroundAuthReply(frame.mac, frame.data, frame.len);
      } else {
        handleFollowerAuthReply(frame.mac, frame.data, frame.len);
      }
      break;
    case SA_PKT_SESSION:
      if (h.fromRole == SA_ROLE_GROUND) {
        handleGroundSessionAck(frame.mac, frame.data, frame.len);
      } else if (h.fromRole == SA_ROLE_FOLLOWER) {
        handleFollowerSessionAck(frame.mac, frame.data, frame.len);
      }
      break;
    case SA_PKT_TELEMETRY:
      handleFollowerTelemetry(frame.mac, frame.data, frame.len);
      break;
    case SA_PKT_REJECT:
      handleFollowerReject(frame.mac, frame.data, frame.len);
      break;
    default:
      sendRejectToGround(h.type, SA_REJECT_BAD_HEADER, h.counter, frame.mac);
      break;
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

#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
void onDataSent(const wifi_tx_info_t *info, esp_now_send_status_t status) {
  if (info == nullptr || info->des_addr == nullptr ||
      !saMacEquals(info->des_addr, GROUND_MAC)) {
    return;
  }
#else
void onDataSent(const uint8_t *mac, esp_now_send_status_t status) {
  if (mac == nullptr || !saMacEquals(mac, GROUND_MAC)) {
    return;
  }
#endif
  if (status == ESP_NOW_SEND_SUCCESS) {
    espNowTxSuccess++;
  } else {
    espNowTxFailure++;
  }
}

void printGroundLinkDiagnostics() {
  uint8_t channelBefore = saCurrentRadioChannel();
  uint8_t actualChannel = channelBefore;
  bool channelRestored = false;
  if (channelBefore != SA_ESPNOW_CHANNEL) {
    channelRestored = saForceRadioChannel(&actualChannel);
  }
  Serial.print("{\"node\":\"leader_drone\",\"event\":\"ground_link_probe\",\"hello_queued\":");
  Serial.print(groundHelloQueued);
  Serial.print(",\"hello_queue_failed\":");
  Serial.print(groundHelloQueueFailed);
  Serial.print(",\"tx_success\":");
  Serial.print(espNowTxSuccess);
  Serial.print(",\"tx_failure\":");
  Serial.print(espNowTxFailure);
  Serial.print(",\"target_channel\":");
  Serial.print(SA_ESPNOW_CHANNEL);
  Serial.print(",\"actual_channel\":");
  Serial.print(actualChannel);
  Serial.print(",\"channel_restored\":");
  Serial.print(channelRestored ? "true" : "false");
  Serial.println("}");
}

void setup() {
  Serial.begin(SA_SERIAL_BAUD);
  delay(300);

  // Calibrate on a quiet bus before ESP-NOW callbacks and authentication begin.
  quad.begin("leader_drone");
  lastFlightUs = micros();

  while (!saInitRadio("leader_drone")) {
    Serial.println("{\"node\":\"leader_drone\",\"event\":\"radio_init_retry\",\"retry_ms\":500}");
    delay(500);
  }
  WiFi.macAddress(leaderMac);
  memcpy(activeGroundMac, GROUND_MAC, 6);
  bool groundPeerOk = saAddPeer(activeGroundMac);
  bool followerPeerOk = saAddPeer(FOLLOWER_MAC);
  bool broadcastPeerOk = saAddPeer(SA_BROADCAST_MAC);
  esp_now_register_recv_cb(onDataRecv);
  esp_now_register_send_cb(onDataSent);

  Serial.print("{\"node\":\"leader_drone\",\"event\":\"peer_config\",\"ground\":\"");
  Serial.print(saMacToString(activeGroundMac));
  Serial.print("\",\"ground_peer_ok\":");
  Serial.print(groundPeerOk ? "true" : "false");
  Serial.print(",\"follower_peer_ok\":");
  Serial.print(followerPeerOk ? "true" : "false");
  Serial.print(",\"broadcast_peer_ok\":");
  Serial.print(broadcastPeerOk ? "true" : "false");
  Serial.println("}");

  sendBeacon();
  beginGroundAuth();
  beginFollowerAuth();
}

void loop() {
  uint32_t nowUs = micros();
  if ((uint32_t)(nowUs - lastFlightUs) >= FLIGHT_PERIOD_US) {
    lastFlightUs += FLIGHT_PERIOD_US;
    if ((uint32_t)(nowUs - lastFlightUs) > FLIGHT_PERIOD_US) {
      lastFlightUs = nowUs;
    }
    serviceFailsafeLanding(millis());
    quad.update(SA_COMMAND_TIMEOUT_MS);
  }

  serviceRxQueue(1, SA_RX_SERVICE_BUDGET_US);

  uint32_t nowMs = millis();
  if (followerReplayPending &&
      nowMs - followerReplayMarkerMs >= 120) {
    followerReplayPending = false;
    if (followerAuthenticated &&
        pendingFollowerReplay.h.session == sessionId) {
      saSendPacket(FOLLOWER_MAC, pendingFollowerReplay);
    }
  }
  if (groundSessionPending && nowMs - lastGroundSessionTxMs >= GROUND_SESSION_RETRY_MS) {
    sendGroundSession();
  } else if (!groundAuthenticated && !groundSessionPending &&
             nowMs - lastGroundHelloMs >= SA_AUTH_RETRY_MS) {
    beginGroundAuth();
  }

  if (!groundAuthenticated && nowMs - lastGroundLinkDiagMs >= 1000) {
    lastGroundLinkDiagMs = nowMs;
    printGroundLinkDiagnostics();
  }

  if (followerSessionPending &&
      nowMs - followerSessionStartedMs >= FOLLOWER_SESSION_TIMEOUT_MS) {
    followerSessionPending = false;
    waitingForFollowerAuth = false;
    followerSessionStartedMs = 0;
    lastHelloMs = nowMs;
  } else if (followerSessionPending &&
             nowMs - lastFollowerSessionTxMs >= FOLLOWER_SESSION_RETRY_MS) {
    sendFollowerSession();
  } else if (!followerAuthenticated && !followerSessionPending &&
             nowMs - lastHelloMs >= FOLLOWER_AUTH_RETRY_MS) {
    beginFollowerAuth();
  }

  if (nowMs - lastGroundTelemetryMs >= SA_TELEMETRY_PERIOD_MS) {
    lastGroundTelemetryMs = nowMs;
    sendLeaderTelemetry();
  }

  if (followerAuthenticated &&
      nowMs - lastFollowerHeartbeatMs >= FOLLOWER_HEARTBEAT_MS) {
    lastFollowerHeartbeatMs = nowMs;
    sendFollowerHeartbeat();
  }

  if (nowMs - lastBeaconMs >= SA_BEACON_PERIOD_MS) {
    lastBeaconMs = nowMs;
    sendBeacon();
  }
}
