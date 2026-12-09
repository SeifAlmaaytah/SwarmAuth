#define QC_ENABLE_MOTORS 1
#include <Adafruit_VL53L0X.h>
#include "../common/swarmauth_common.h"
#include "../common/quad_control.h"

// Board 2: follower drone (generic placeholder MACs — replace with your board STA MACs).
// Normal commands arrive through the leader. During an authenticated election,
// this board can open a separate backup session directly with the ground bridge.
const uint8_t LEADER_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
const uint8_t GROUND_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};

// Same as leader_drone.ino. The malicious node intentionally does not know this.
const uint8_t PAIR_PSK[SA_KEY_LEN] = {
  0x91, 0x21, 0x4B, 0x7C, 0xA4, 0x7D, 0xB2, 0x0F,
  0xEE, 0x10, 0xC3, 0x55, 0x64, 0xC9, 0x42, 0xD8,
  0x2A, 0x9E, 0x03, 0x7B, 0x44, 0x18, 0xF1, 0x6C,
  0x0B, 0xAD, 0x99, 0x70, 0x13, 0x5E, 0xC0, 0x31
};

// Unique follower<->ground election key. Do not copy this key into the
// malicious sketch. Future eligible nodes should each receive a different key
// and priority entry on the ground bridge.
const uint8_t BACKUP_GROUND_PSK[SA_KEY_LEN] = {
  0x5D, 0xC8, 0x27, 0x91, 0x14, 0xE3, 0x6A, 0xB0,
  0x73, 0x2F, 0x99, 0x45, 0xC1, 0x08, 0xDE, 0x62,
  0x3B, 0xA7, 0x50, 0x1C, 0xF4, 0x86, 0x2D, 0xB9,
  0x0E, 0x71, 0xD5, 0x38, 0xAC, 0x43, 0x16, 0xEF
};

static const uint8_t ELECTION_PRIORITY = 1;

SaRxQueue rxQueue;
QuadController quad;
QuadCommand localCommand;

uint8_t followerMac[6] = {};
uint8_t leaderNonce[SA_NONCE_LEN] = {};
uint8_t followerNonce[SA_NONCE_LEN] = {};
uint8_t sessionKey[SA_KEY_LEN] = {};
uint8_t electionLeaderNonce[SA_NONCE_LEN] = {};
uint8_t electionGroundNonce[SA_NONCE_LEN] = {};
uint8_t electionSessionKey[SA_KEY_LEN] = {};

uint32_t seqNo = 1;
uint32_t sessionId = 0;
uint32_t leaderCommandCounterLast = 0;
uint32_t leaderHeartbeatCounterLast = 0;
uint32_t telemetryCounter = 1;
uint32_t lastCommandMs = 0;
uint32_t lastTelemetryMs = 0;
uint32_t lastRejectReportMs = 0;
uint32_t lastLeaderPacketMs = 0;
uint32_t lastElectionHelloMs = 0;
uint32_t lastElectionSessionMs = 0;
uint32_t electionSessionId = 0;
uint32_t electionGroundCounterLast = 0;
uint32_t replayDemoMarkerCounter = 0;
uint32_t replayDemoMarkerMs = 0;

bool authenticated = false;
bool leaderSessionEverActive = false;
bool electionWaitingForReply = false;
bool electionSessionPending = false;
bool electionPromoted = false;
uint8_t lastRejectCode = 0;

static const uint32_t FLIGHT_PERIOD_US = 4000;
static const uint32_t ELECTION_LIVE_LEADER_LOSS_MS = 750;
static const uint32_t ELECTION_STARTUP_LEADER_LOSS_MS = 2500;
static const uint32_t ELECTION_RANK_STEP_MS = 300;
static const uint32_t ELECTION_SESSION_RETRY_MS = 150;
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

void sendElectionSession();

void cancelElectionAttempt() {
  electionWaitingForReply = false;
  electionSessionPending = false;
  electionSessionId = 0;
  electionGroundCounterLast = 0;
  memset(electionSessionKey, 0, sizeof(electionSessionKey));
}

void noteValidLeaderPacket() {
  lastLeaderPacketMs = millis();
  if (!electionPromoted && (electionWaitingForReply || electionSessionPending)) {
    cancelElectionAttempt();
    Serial.println("{\"node\":\"follower_drone\",\"event\":\"leader_election_cancelled\",\"reason\":\"primary_returned\"}");
  }
}

void beginElectionAuth() {
  if (electionPromoted) {
    return;
  }
  if (electionSessionPending) {
    sendElectionSession();
    return;
  }

  if (!electionWaitingForReply) {
    saRandomBytes(electionLeaderNonce, SA_NONCE_LEN);
    electionWaitingForReply = true;
    electionSessionId = 0;
    electionGroundCounterLast = 0;
    Serial.print("{\"node\":\"follower_drone\",\"event\":\"leader_election_started\",\"priority\":");
    Serial.print(ELECTION_PRIORITY);
    Serial.println("}");
  }

  SaHelloPacket packet = {};
  saFillHeader(packet.h, SA_PKT_HELLO, SA_ROLE_FOLLOWER, seqNo++, 0, 0,
               SA_HELLO_FLAG_ELECTION);
  memcpy(packet.leaderNonce, electionLeaderNonce, SA_NONCE_LEN);
  saSignPacket(packet, BACKUP_GROUND_PSK);
  saSendPacket(GROUND_MAC, packet);
  lastElectionHelloMs = millis();
}

void sendElectionSession() {
  if (!electionSessionPending || electionSessionId == 0) {
    return;
  }

  SaSessionPacket packet = {};
  saFillHeader(packet.h, SA_PKT_SESSION, SA_ROLE_FOLLOWER, seqNo++,
               electionSessionId, 0, SA_HELLO_FLAG_ELECTION);
  memcpy(packet.leaderNonce, electionLeaderNonce, SA_NONCE_LEN);
  memcpy(packet.followerNonce, electionGroundNonce, SA_NONCE_LEN);
  saSignPacket(packet, BACKUP_GROUND_PSK);
  saSendPacket(GROUND_MAC, packet);
  lastElectionSessionMs = millis();
}

void finishElectionAuth() {
  do {
    electionSessionId = esp_random();
  } while (electionSessionId == 0);

  saDeriveGroundSessionKey(electionSessionKey, BACKUP_GROUND_PSK,
                           electionGroundNonce, electionLeaderNonce,
                           GROUND_MAC, followerMac, electionSessionId);
  electionWaitingForReply = false;
  electionSessionPending = true;
  electionGroundCounterLast = 0;
  sendElectionSession();
}

void sendRejectToLeader(uint8_t rejectedType, uint8_t code, uint32_t seenCounter,
                        const uint8_t offenderMac[6]) {
  lastRejectCode = code;

  uint32_t now = millis();
  if (now - lastRejectReportMs < SA_REJECT_REPORT_PERIOD_MS) {
    return;
  }
  lastRejectReportMs = now;

  SaRejectPacket packet = {};
  saFillHeader(packet.h, SA_PKT_REJECT, SA_ROLE_FOLLOWER, seqNo++, sessionId,
               telemetryCounter++);
  packet.rejectedType = rejectedType;
  packet.code = code;
  packet.seenCounter = seenCounter;
  memcpy(packet.offenderMac, offenderMac, 6);
  saSignPacket(packet, PAIR_PSK);
  saSendPacket(LEADER_MAC, packet);
}

void sendAuthReply(bool createNonce = true) {
  SaAuthReplyPacket packet = {};
  if (createNonce) {
    saRandomBytes(followerNonce, SA_NONCE_LEN);
  }
  saFillHeader(packet.h, SA_PKT_AUTH_REPLY, SA_ROLE_FOLLOWER, seqNo++, 0, 0);
  memcpy(packet.leaderNonce, leaderNonce, SA_NONCE_LEN);
  memcpy(packet.followerNonce, followerNonce, SA_NONCE_LEN);
  saSignPacket(packet, PAIR_PSK);
  saSendPacket(LEADER_MAC, packet);
}

void sendSessionAck() {
  if (!authenticated || sessionId == 0) {
    return;
  }

  SaSessionPacket ack = {};
  saFillHeader(ack.h, SA_PKT_SESSION, SA_ROLE_FOLLOWER, seqNo++, sessionId, 0);
  memcpy(ack.leaderNonce, leaderNonce, SA_NONCE_LEN);
  memcpy(ack.followerNonce, followerNonce, SA_NONCE_LEN);
  saSignPacket(ack, sessionKey);
  saSendPacket(LEADER_MAC, ack);
}

void handleHello(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaHelloPacket)) {
    sendRejectToLeader(SA_PKT_HELLO, SA_REJECT_BAD_LENGTH, 0, mac);
    return;
  }
  if (!saMacEquals(mac, LEADER_MAC)) {
    sendRejectToLeader(SA_PKT_HELLO, SA_REJECT_UNKNOWN_PEER, 0, mac);
    return;
  }

  SaHelloPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_HELLO)) {
    sendRejectToLeader(SA_PKT_HELLO, SA_REJECT_BAD_HEADER, packet.h.counter, mac);
    return;
  }
  if (!saVerifyPacket(packet, PAIR_PSK)) {
    sendRejectToLeader(SA_PKT_HELLO, SA_REJECT_BAD_TAG, packet.h.counter, mac);
    return;
  }

  noteValidLeaderPacket();
  const bool sameChallenge =
      memcmp(packet.leaderNonce, leaderNonce, SA_NONCE_LEN) == 0;
  if (sameChallenge) {
    if (authenticated && sessionId != 0) {
      sendSessionAck();
    } else {
      // A MAC-layer retry of the same HELLO must reuse the same follower nonce.
      // Generating a second nonce creates two competing handshakes.
      sendAuthReply(false);
    }
    return;
  }
  memcpy(leaderNonce, packet.leaderNonce, SA_NONCE_LEN);
  authenticated = false;
  sessionId = 0;
  leaderCommandCounterLast = 0;
  leaderHeartbeatCounterLast = 0;
  replayDemoMarkerCounter = 0;
  replayDemoMarkerMs = 0;
  lastRejectCode = 0;
  sendAuthReply();
}

void handleSession(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaSessionPacket)) {
    sendRejectToLeader(SA_PKT_SESSION, SA_REJECT_BAD_LENGTH, 0, mac);
    return;
  }
  if (!saMacEquals(mac, LEADER_MAC)) {
    sendRejectToLeader(SA_PKT_SESSION, SA_REJECT_UNKNOWN_PEER, 0, mac);
    return;
  }

  SaSessionPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_SESSION) || packet.h.session == 0) {
    sendRejectToLeader(SA_PKT_SESSION, SA_REJECT_BAD_HEADER, packet.h.counter, mac);
    return;
  }
  if (!saVerifyPacket(packet, PAIR_PSK)) {
    sendRejectToLeader(SA_PKT_SESSION, SA_REJECT_BAD_TAG, packet.h.counter, mac);
    return;
  }
  if (memcmp(packet.leaderNonce, leaderNonce, SA_NONCE_LEN) != 0 ||
      memcmp(packet.followerNonce, followerNonce, SA_NONCE_LEN) != 0) {
    // This is a delayed session packet from an older legitimate challenge.
    // It cannot authenticate, but it is not an attack signal.
    return;
  }

  noteValidLeaderPacket();
  if (authenticated && packet.h.session == sessionId) {
    // The Leader retries SESSION until it receives the ACK. A delayed retry
    // must not reset live replay counters after commands have already arrived.
    sendSessionAck();
    return;
  }
  sessionId = packet.h.session;
  saDeriveSessionKey(sessionKey, PAIR_PSK, leaderNonce, followerNonce,
                     LEADER_MAC, followerMac, sessionId);
  authenticated = true;
  leaderSessionEverActive = true;
  leaderCommandCounterLast = 0;
  leaderHeartbeatCounterLast = 0;
  replayDemoMarkerCounter = 0;
  replayDemoMarkerMs = 0;
  lastCommandMs = millis();
  lastRejectCode = 0;
  sendSessionAck();
}

void applyLocalCommand(const SaCommandPacket &packet) {
  localCommand.throttle = packet.throttle;
  localCommand.rollDeg10 = packet.rollDeg10;
  localCommand.pitchDeg10 = packet.pitchDeg10;
  localCommand.yawDeg10 = packet.yawDeg10;
  localCommand.altitudeCm = packet.altitudeCm;
  bool requestedArmed = packet.armed != 0;
  if (!requestedArmed) {
    failsafeLandedLatched = false;
  }
  localCommand.armed = requestedArmed && !failsafeLandedLatched;
  localCommand.altitudeHold = (packet.mode & SA_MODE_ALTITUDE_HOLD) != 0;
  failsafeLandingActive = false;
  failsafeNearGroundSinceMs = 0;
  failsafeThrottleZeroSinceMs = 0;
  quad.setCommand(localCommand);
}

void handleCommand(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaCommandPacket)) {
    sendRejectToLeader(SA_PKT_COMMAND, SA_REJECT_BAD_LENGTH, 0, mac);
    return;
  }
  if (!authenticated) {
    sendRejectToLeader(SA_PKT_COMMAND, SA_REJECT_NOT_AUTHENTICATED, 0, mac);
    return;
  }
  if (!saMacEquals(mac, LEADER_MAC)) {
    sendRejectToLeader(SA_PKT_COMMAND, SA_REJECT_UNKNOWN_PEER, 0, mac);
    return;
  }

  SaCommandPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_COMMAND) ||
      packet.h.session != sessionId) {
    sendRejectToLeader(SA_PKT_COMMAND, SA_REJECT_BAD_SESSION, packet.h.counter, mac);
    return;
  }
  if (!saVerifyPacket(packet, sessionKey)) {
    sendRejectToLeader(SA_PKT_COMMAND, SA_REJECT_BAD_TAG, packet.h.counter, mac);
    return;
  }
  if (packet.h.counter <= leaderCommandCounterLast) {
    const bool replayDemoActive = replayDemoMarkerCounter != 0 &&
                                  millis() - replayDemoMarkerMs <= 1200;
    const bool isMarkerRetry = packet.h.counter == replayDemoMarkerCounter;
    if (replayDemoActive && !isMarkerRetry &&
        packet.h.counter < replayDemoMarkerCounter) {
      // This path is armed only by the fresh signed marker sent for the Replay
      // button. Ordinary authenticated duplicates are dropped silently.
      replayDemoMarkerCounter = 0;
      replayDemoMarkerMs = 0;
      sendRejectToLeader(SA_PKT_COMMAND, SA_REJECT_REPLAY, packet.h.counter, mac);
    }
    return;
  }

  noteValidLeaderPacket();
  leaderCommandCounterLast = packet.h.counter;
  lastCommandMs = millis();
  if (packet.mode & SA_MODE_REPLAY_PROBE) {
    replayDemoMarkerCounter = packet.h.counter;
    replayDemoMarkerMs = millis();
    return;
  }
  applyLocalCommand(packet);
}

void handleLeaderHeartbeat(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaBeaconPacket) || !authenticated ||
      !saMacEquals(mac, LEADER_MAC)) {
    return;
  }

  SaBeaconPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_BEACON) ||
      packet.h.fromRole != SA_ROLE_LEADER ||
      packet.h.session != sessionId ||
      packet.h.counter <= leaderHeartbeatCounterLast ||
      !saVerifyPacket(packet, sessionKey)) {
    return;
  }

  leaderHeartbeatCounterLast = packet.h.counter;
  noteValidLeaderPacket();
}

void handleElectionAuthReply(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaAuthReplyPacket) ||
      !saMacEquals(mac, GROUND_MAC) || electionPromoted) {
    return;
  }

  SaAuthReplyPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_AUTH_REPLY) ||
      packet.h.fromRole != SA_ROLE_GROUND ||
      !saVerifyPacket(packet, BACKUP_GROUND_PSK) ||
      memcmp(packet.leaderNonce, electionLeaderNonce, SA_NONCE_LEN) != 0) {
    return;
  }

  if (electionSessionPending) {
    if (memcmp(packet.followerNonce, electionGroundNonce, SA_NONCE_LEN) == 0) {
      sendElectionSession();
    }
    return;
  }
  if (!electionWaitingForReply) {
    return;
  }

  memcpy(electionGroundNonce, packet.followerNonce, SA_NONCE_LEN);
  finishElectionAuth();
}

void handleElectionSessionAck(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaSessionPacket) || !electionSessionPending ||
      !saMacEquals(mac, GROUND_MAC)) {
    return;
  }

  SaSessionPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_SESSION) ||
      packet.h.fromRole != SA_ROLE_GROUND ||
      packet.h.session != electionSessionId ||
      memcmp(packet.leaderNonce, electionLeaderNonce, SA_NONCE_LEN) != 0 ||
      memcmp(packet.followerNonce, electionGroundNonce, SA_NONCE_LEN) != 0 ||
      !saVerifyPacket(packet, electionSessionKey)) {
    return;
  }

  electionPromoted = true;
  electionWaitingForReply = false;
  electionSessionPending = false;
  authenticated = false;
  sessionId = 0;
  leaderCommandCounterLast = 0;
  telemetryCounter = 1;
  lastCommandMs = millis();
  Serial.print("{\"node\":\"follower_drone\",\"event\":\"leader_elected\",\"priority\":");
  Serial.print(ELECTION_PRIORITY);
  Serial.println("}");
}

void handleGroundHelloNudge(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaHelloPacket) || !saMacEquals(mac, GROUND_MAC) ||
      electionPromoted) {
    return;
  }

  SaHelloPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (saHeaderLooksValid(packet.h, SA_PKT_HELLO) &&
      packet.h.fromRole == SA_ROLE_GROUND &&
      saVerifyPacket(packet, BACKUP_GROUND_PSK)) {
    beginElectionAuth();
  }
}

void handleGroundCommand(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaCommandPacket) || !electionPromoted ||
      !saMacEquals(mac, GROUND_MAC)) {
    return;
  }

  SaCommandPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_COMMAND) ||
      packet.h.fromRole != SA_ROLE_GROUND ||
      packet.h.session != electionSessionId ||
      !saVerifyPacket(packet, electionSessionKey) ||
      packet.h.counter <= electionGroundCounterLast ||
      saCommandTarget(packet.mode) != SA_TARGET_LEADER) {
    return;
  }

  electionGroundCounterLast = packet.h.counter;
  lastCommandMs = millis();
  if (packet.h.flags & SA_CMD_FLAG_DISARM_ALL) {
    localCommand.armed = false;
    localCommand.throttle = 0;
    failsafeLandedLatched = false;
    failsafeLandingActive = false;
    quad.disarm();
    return;
  }
  applyLocalCommand(packet);
}

void serviceFailsafeLanding(uint32_t nowMs) {
  if (!localCommand.armed) {
    failsafeLandingActive = false;
    failsafeNearGroundSinceMs = 0;
    failsafeThrottleZeroSinceMs = 0;
    return;
  }
  if (!failsafeLandingActive && nowMs - lastCommandMs < LINK_LOSS_TRIGGER_MS) {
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
    Serial.println("{\"node\":\"follower_drone\",\"event\":\"failsafe_landing_started\"}");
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
    failsafeLandingActive = false;
    Serial.println("{\"node\":\"follower_drone\",\"event\":\"failsafe_landed_disarmed\"}");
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
      failsafeLandingActive = false;
      Serial.println("{\"node\":\"follower_drone\",\"event\":\"failsafe_zero_throttle_disarmed\"}");
      return;
    }
  } else {
    failsafeThrottleZeroSinceMs = 0;
  }
  quad.setCommand(failsafeCommand);
}

void serviceLeaderElection(uint32_t nowMs) {
  if (electionPromoted) {
    if (nowMs - lastCommandMs < ELECTION_LIVE_LEADER_LOSS_MS) {
      return;
    }
    electionPromoted = false;
    cancelElectionAttempt();
    Serial.println("{\"node\":\"follower_drone\",\"event\":\"elected_ground_link_lost\",\"action\":\"reauthenticate\"}");
    beginElectionAuth();
    return;
  }
  if (electionSessionPending) {
    if (nowMs - lastElectionSessionMs >= ELECTION_SESSION_RETRY_MS) {
      sendElectionSession();
    }
    return;
  }
  if (electionWaitingForReply) {
    if (nowMs - lastElectionHelloMs >= SA_AUTH_RETRY_MS) {
      beginElectionAuth();
    }
    return;
  }

  const uint32_t baseLossMs = leaderSessionEverActive
                                  ? ELECTION_LIVE_LEADER_LOSS_MS
                                  : ELECTION_STARTUP_LEADER_LOSS_MS;
  const uint32_t rankDelayMs = (uint32_t)(ELECTION_PRIORITY - 1) *
                               ELECTION_RANK_STEP_MS;
  if (nowMs - lastLeaderPacketMs >= baseLossMs + rankDelayMs) {
    beginElectionAuth();
  }
}

void sendTelemetry() {
  if (!authenticated && !electionPromoted) {
    return;
  }

  const bool directToGround = electionPromoted;
  const uint32_t activeSession = directToGround ? electionSessionId : sessionId;
  // Command and lease-heartbeat counters share the Leader's monotonic
  // sequence. Echo the newest one so the Leader can measure a live K_LF RTT
  // even while the Follower is disarmed and receiving only lease probes.
  const uint32_t lastCommandCounter = directToGround
                                          ? electionGroundCounterLast
                                          : max(leaderCommandCounterLast,
                                                leaderHeartbeatCounterLast);
  const uint8_t *activeKey = directToGround ? electionSessionKey : sessionKey;
  const uint8_t *destination = directToGround ? GROUND_MAC : LEADER_MAC;
  const QuadTelemetry &q = quad.telemetry();
  SaTelemetryPacket packet = {};
  saFillHeader(packet.h, SA_PKT_TELEMETRY, SA_ROLE_FOLLOWER, seqNo++, activeSession,
               telemetryCounter++);
  packet.uptimeMs = millis();
  packet.lastCommandCounter = lastCommandCounter;
  packet.rollDeg10 = q.rollDeg10;
  packet.pitchDeg10 = q.pitchDeg10;
  packet.yawRateDeg10 = q.yawRateDeg10;
  packet.altitudeCm = q.altitudeCm;
  packet.batteryMv = q.batteryMv;
  memcpy(packet.motorDuty, q.motorDuty, sizeof(packet.motorDuty));
  packet.authenticated = 1;
  packet.lastReject = lastRejectCode;
  packet.mpuOk = q.mpuOk ? 1 : 0;
  packet.tofOk = q.tofOk ? 1 : 0;
  packet.motorOutputEnabled = q.outputEnabled ? 1 : 0;
  packet.tofStatus = q.tofStatus;
  packet.kGlLatencyMs = SA_LATENCY_UNAVAILABLE_MS;
  packet.kLfLatencyMs = SA_LATENCY_UNAVAILABLE_MS;
  saSignPacket(packet, activeKey);
  saSendPacket(destination, packet);
}

void processFrame(const SaRxFrame &frame) {
  if (frame.len < sizeof(SaHeader)) {
    if (!electionPromoted && saMacEquals(frame.mac, LEADER_MAC)) {
      sendRejectToLeader(0, SA_REJECT_BAD_LENGTH, 0, frame.mac);
    }
    return;
  }

  SaHeader h;
  memcpy(&h, frame.data, sizeof(h));
  if (h.magic != SA_MAGIC || h.version != SA_VERSION) {
    if (!electionPromoted && saMacEquals(frame.mac, LEADER_MAC)) {
      sendRejectToLeader(h.type, SA_REJECT_BAD_HEADER, h.counter, frame.mac);
    }
    return;
  }

  if (saMacEquals(frame.mac, GROUND_MAC)) {
    switch (h.type) {
      case SA_PKT_HELLO:
        handleGroundHelloNudge(frame.mac, frame.data, frame.len);
        break;
      case SA_PKT_AUTH_REPLY:
        handleElectionAuthReply(frame.mac, frame.data, frame.len);
        break;
      case SA_PKT_SESSION:
        handleElectionSessionAck(frame.mac, frame.data, frame.len);
        break;
      case SA_PKT_COMMAND:
        handleGroundCommand(frame.mac, frame.data, frame.len);
        break;
      default:
        break;
    }
    return;
  }

  if (electionPromoted || !saMacEquals(frame.mac, LEADER_MAC)) {
    return;
  }

  switch (h.type) {
    case SA_PKT_HELLO:
      handleHello(frame.mac, frame.data, frame.len);
      break;
    case SA_PKT_SESSION:
      handleSession(frame.mac, frame.data, frame.len);
      break;
    case SA_PKT_COMMAND:
      handleCommand(frame.mac, frame.data, frame.len);
      break;
    case SA_PKT_BEACON:
      handleLeaderHeartbeat(frame.mac, frame.data, frame.len);
      break;
    default:
      sendRejectToLeader(h.type, SA_REJECT_BAD_HEADER, h.counter, frame.mac);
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

void setup() {
  Serial.begin(SA_SERIAL_BAUD);
  delay(300);

  // Finish the stationary MPU baseline before enabling any radio traffic.
  quad.begin("follower_drone");
  lastFlightUs = micros();

  if (!saInitRadio("follower_drone")) {
    return;
  }
  WiFi.macAddress(followerMac);
  bool leaderPeerOk = saAddPeer(LEADER_MAC);
  bool groundPeerOk = saAddPeer(GROUND_MAC);
  esp_now_register_recv_cb(onDataRecv);
  lastLeaderPacketMs = millis();
  lastCommandMs = lastLeaderPacketMs;

  Serial.print("{\"node\":\"follower_drone\",\"event\":\"peer_config\",\"leader\":\"");
  Serial.print(saMacToString(LEADER_MAC));
  Serial.print("\",\"leader_peer_ok\":");
  Serial.print(leaderPeerOk ? "true" : "false");
  Serial.print(",\"ground\":\"");
  Serial.print(saMacToString(GROUND_MAC));
  Serial.print("\",\"ground_peer_ok\":");
  Serial.print(groundPeerOk ? "true" : "false");
  Serial.print(",\"election_priority\":");
  Serial.print(ELECTION_PRIORITY);
  Serial.println("}");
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
  serviceLeaderElection(nowMs);
  if ((authenticated || electionPromoted) &&
      nowMs - lastTelemetryMs >= SA_TELEMETRY_PERIOD_MS) {
    lastTelemetryMs = nowMs;
    sendTelemetry();
  }
}
