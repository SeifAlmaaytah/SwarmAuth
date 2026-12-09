#include "../common/swarmauth_common.h"

// Board 4: plug this ESP32 into the laptop.
// Generic placeholder MACs — replace with each board's STA MAC (via firmware/macfinder/macfinder.ino).
const uint8_t LEADER_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
const uint8_t FOLLOWER_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x03};

// Optional: replace with the malicious board MAC if you want to trigger attacks
// from the laptop dashboard instead of letting the malicious board auto-attack.
const uint8_t MALICIOUS_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x04};

// Ground<->leader command key. Same value must be in leader_drone.ino.
const uint8_t GROUND_PSK[SA_KEY_LEN] = {
  0x31, 0x06, 0x19, 0xA2, 0xC8, 0x45, 0x83, 0xB7,
  0xD1, 0x6E, 0x76, 0x90, 0x22, 0xBA, 0x45, 0x01,
  0x8C, 0xD2, 0x5E, 0xB3, 0x01, 0xAE, 0x42, 0xC0,
  0x77, 0x18, 0x51, 0xEA, 0x3D, 0xA7, 0x91, 0x04
};

// Each trusted election candidate needs its own key and priority. Add future
// physical followers to ELECTION_CANDIDATES; never add the malicio=us board.
const uint8_t FOLLOWER_ELECTION_PSK[SA_KEY_LEN] = {
  0x5D, 0xC8, 0x27, 0x91, 0x14, 0xE3, 0x6A, 0xB0,
  0x73, 0x2F, 0x99, 0x45, 0xC1, 0x08, 0xDE, 0x62,
  0x3B, 0xA7, 0x50, 0x1C, 0xF4, 0x86, 0x2D, 0xB9,
  0x0E, 0x71, 0xD5, 0x38, 0xAC, 0x43, 0x16, 0xEF
};

struct ElectionCandidate {
  const uint8_t *mac;
  const uint8_t *psk;
  uint8_t priority;
  const char *name;
};

const ElectionCandidate ELECTION_CANDIDATES[] = {
  {FOLLOWER_MAC, FOLLOWER_ELECTION_PSK, 1, "follower"},
};
static const size_t ELECTION_CANDIDATE_COUNT =
    sizeof(ELECTION_CANDIDATES) / sizeof(ELECTION_CANDIDATES[0]);

// Separate ground<->malicious control key. The malicious board still does not
// know GROUND_PSK or PAIR_PSK and cannot impersonate a trusted swarm member.
const uint8_t ATTACK_CONTROL_PSK[SA_KEY_LEN] = {
  0xA0, 0x14, 0x74, 0x31, 0x55, 0xCE, 0x92, 0x0B,
  0x63, 0xD1, 0x08, 0xFE, 0x9B, 0x20, 0x13, 0x7D,
  0x42, 0x31, 0x50, 0xA9, 0xE1, 0x8D, 0x33, 0xBA,
  0x72, 0x9E, 0x48, 0xC4, 0x29, 0x11, 0xF8, 0x66
};

struct QuadCommand {
  int16_t throttle = 0;
  int16_t rollDeg10 = 0;
  int16_t pitchDeg10 = 0;
  int16_t yawDeg10 = 0;
  int16_t altitudeCm = 80;
  uint8_t armed = 0;
  uint8_t mode = 0;
};

uint32_t seqNo = 1;
uint32_t commandCounter = 1;
uint32_t leaderTelemetryCounterLast = 0;
uint32_t lastTelemetryUptimeMs = 0;
uint32_t maliciousTelemetryCounterLast = 0;
uint32_t lastMaliciousTelemetryUptimeMs = 0;
uint32_t lastSendMs = 0;
uint32_t lastGroundHelloNudgeMs = 0;
uint32_t lastRadioDiagMs = 0;
uint32_t lastPcHeartbeatMs = 0;
uint32_t telemetryOk = 0;
uint32_t telemetryRejected = 0;
uint32_t attackReports = 0;
uint8_t groundMac[6] = {};
uint8_t activeLeaderMac[6] = {};
uint8_t groundNonce[SA_NONCE_LEN] = {};
uint8_t groundLeaderNonce[SA_NONCE_LEN] = {};
uint8_t groundSessionKey[SA_KEY_LEN] = {};
uint32_t groundSessionId = 0;
bool groundAuthenticated = false;
bool waitingForGroundSession = false;
const uint8_t *activeLeaderPsk = GROUND_PSK;
uint8_t activeLeaderRole = SA_ROLE_LEADER;
uint8_t activeLeaderPriority = 0;
const char *activeLeaderName = "leader";
bool backupLeaderActive = false;
uint32_t lastPrimarySeenMs = 0;
uint32_t lastElectionDecisionLogMs = 0;

volatile uint32_t radioRxFrames = 0;
volatile uint32_t radioRxQueueDrops = 0;
volatile uint32_t leaderTxSuccess = 0;
volatile uint32_t leaderTxFailure = 0;
uint32_t groundNudgeQueued = 0;
uint32_t groundNudgeQueueFailed = 0;

SaRxQueue rxQueue;
QuadCommand controlCommands[SA_TARGET_COUNT];
uint8_t activeControlTarget = SA_TARGET_LEADER;
uint8_t roundRobinTarget = SA_TARGET_LEADER;
bool commandSuppressed[SA_TARGET_COUNT] = {false, false, false};
uint32_t lastTargetSendMs[SA_TARGET_COUNT] = {0, 0, 0};
uint8_t urgentCommandRepeats[SA_TARGET_COUNT] = {0, 0, 0};
String serialLine;

// One radio slot every 10 ms can sustain two flying targets at 50 Hz each.
// Disarmed, unselected targets do not consume airtime. If all three drones are
// armed, the fair scheduler naturally gives each about 33 Hz.
static const uint32_t RADIO_COMMAND_SLOT_MS = 10;
static const uint32_t PC_HEARTBEAT_TIMEOUT_MS = 2200;
static const uint32_t ELECTION_PRIMARY_STALE_MS = 650;
static const uint32_t ELECTION_STARTUP_GRACE_MS = 1500;

struct LiveLatencyProbe {
  uint32_t counter;
  uint32_t sentMs;
};

static const uint8_t K_GL_PROBE_COUNT = 32;
LiveLatencyProbe kGlProbes[K_GL_PROBE_COUNT] = {};
uint8_t nextKGlProbe = 0;
uint32_t lastKGlAckCounter = 0;
uint16_t kGlLiveLatencyMs = SA_LATENCY_UNAVAILABLE_MS;

void resetKGlLatency() {
  memset(kGlProbes, 0, sizeof(kGlProbes));
  nextKGlProbe = 0;
  lastKGlAckCounter = 0;
  kGlLiveLatencyMs = SA_LATENCY_UNAVAILABLE_MS;
}

void recordKGlProbe(uint32_t counter, uint32_t sentMs) {
  kGlProbes[nextKGlProbe].counter = counter;
  kGlProbes[nextKGlProbe].sentMs = sentMs;
  nextKGlProbe = (nextKGlProbe + 1) % K_GL_PROBE_COUNT;
}

void updateKGlLatency(uint32_t acknowledgedCounter, uint32_t receivedMs) {
  if (acknowledgedCounter == 0 || acknowledgedCounter == lastKGlAckCounter) {
    return;
  }
  for (uint8_t i = 0; i < K_GL_PROBE_COUNT; ++i) {
    if (kGlProbes[i].counter != acknowledgedCounter) {
      continue;
    }
    kGlLiveLatencyMs = saMeasuredLatencyMs(kGlProbes[i].sentMs, receivedMs);
    lastKGlAckCounter = acknowledgedCounter;
    return;
  }
}

const ElectionCandidate *findElectionCandidate(const uint8_t mac[6]) {
  for (size_t i = 0; i < ELECTION_CANDIDATE_COUNT; ++i) {
    if (saMacEquals(mac, ELECTION_CANDIDATES[i].mac)) {
      return &ELECTION_CANDIDATES[i];
    }
  }
  return nullptr;
}

const char *controlTargetName(uint8_t target) {
  switch (target) {
    case SA_TARGET_LEADER: return "leader";
    case SA_TARGET_FOLLOWER: return "follower";
    case SA_TARGET_MALICIOUS: return "malicious";
    default: return "invalid";
  }
}

bool sendCommandToTarget(uint8_t target, uint8_t flags = 0);

bool targetNeedsPeriodicCommand(uint8_t target) {
  if (target >= SA_TARGET_COUNT || commandSuppressed[target]) {
    return false;
  }

  // The active leader must ALWAYS receive continuous commands to prevent
  // it from timing out. Target 0 is the logical Leader control regardless of
  // whether the physical primary or the promoted backup currently owns it.
  if (target == SA_TARGET_LEADER) {
    return true;
  }
  if (target == SA_TARGET_FOLLOWER && backupLeaderActive) {
    return false;
  }

  return controlCommands[target].armed != 0 || urgentCommandRepeats[target] != 0;
}

void serviceCommandScheduler(uint32_t nowMs) {
  for (uint8_t offset = 0; offset < SA_TARGET_COUNT; ++offset) {
    const uint8_t target = (roundRobinTarget + offset) % SA_TARGET_COUNT;
    if (!targetNeedsPeriodicCommand(target)) {
      continue;
    }
    if (urgentCommandRepeats[target] == 0 &&
        nowMs - lastTargetSendMs[target] < SA_COMMAND_PERIOD_MS) {
      continue;
    }

    const bool queued = sendCommandToTarget(target);
    lastTargetSendMs[target] = nowMs;
    if (queued && urgentCommandRepeats[target] > 0) {
      urgentCommandRepeats[target]--;
    }
    roundRobinTarget = (target + 1) % SA_TARGET_COUNT;
    return;
  }
}

void selectActiveLeader(const uint8_t mac[6], uint8_t role, const uint8_t *psk,
                        uint8_t priority, const char *name, const char *reason) {
  bool changed = !saMacEquals(activeLeaderMac, mac) || activeLeaderRole != role;
  memcpy(activeLeaderMac, mac, 6);
  saAddPeer(activeLeaderMac);
  activeLeaderRole = role;
  activeLeaderPsk = psk;
  activeLeaderPriority = priority;
  activeLeaderName = name;
  backupLeaderActive = role != SA_ROLE_LEADER;
  groundAuthenticated = false;
  waitingForGroundSession = false;
  groundSessionId = 0;
  commandCounter = 1;
  leaderTelemetryCounterLast = 0;
  lastTelemetryUptimeMs = 0;
  resetKGlLatency();
  memset(groundSessionKey, 0, sizeof(groundSessionKey));

  if (!changed) {
    return;
  }
  // A leadership transition never carries an armed command across aircraft.
  // The operator must explicitly arm the newly selected Leader control.
  controlCommands[SA_TARGET_LEADER].armed = 0;
  controlCommands[SA_TARGET_LEADER].throttle = 0;
  controlCommands[SA_TARGET_FOLLOWER].armed = 0;
  controlCommands[SA_TARGET_FOLLOWER].throttle = 0;
  commandSuppressed[SA_TARGET_LEADER] = false;
  commandSuppressed[SA_TARGET_FOLLOWER] = false;
  activeControlTarget = SA_TARGET_LEADER;
  Serial.print("{\"node\":\"ground\",\"event\":\"leader_selected\",\"reason\":\"");
  Serial.print(reason);
  Serial.print("\",\"leader\":\"");
  Serial.print(saMacToString(activeLeaderMac));
  Serial.print("\",\"role\":\"");
  Serial.print(activeLeaderName);
  Serial.print("\",\"priority\":");
  Serial.print(activeLeaderPriority);
  Serial.print(",\"elected\":");
  Serial.print(backupLeaderActive ? "true" : "false");
  Serial.println("}");
}

void printHelp() {
  Serial.println("{\"node\":\"ground\",\"event\":\"help\",\"commands\":\"auth | arm [target0-2] | disarm [target0-2|all] | cmd <thr0-1000> <rollDeg10> <pitchDeg10> <yawDeg10> <altCm> <altHold0/1> <target0-2> | motortest <0-3|255> <pwm0-1023> <ms> | replay | attack badtag | attack fakeauth | attack burst | attack stop | status\"}");
}

void printStatus() {
  Serial.print("{\"node\":\"ground\",\"event\":\"status\",\"cmd_counter_next\":");
  Serial.print(commandCounter);
  Serial.print(",\"telemetry_ok\":");
  Serial.print(telemetryOk);
  Serial.print(",\"telemetry_rejected\":");
  Serial.print(telemetryRejected);
  Serial.print(",\"attack_reports\":");
  Serial.print(attackReports);
  Serial.print(",\"ground_mac\":\"");
  Serial.print(saMacToString(groundMac));
  Serial.print("\",\"configured_leader\":\"");
  Serial.print(saMacToString(LEADER_MAC));
  Serial.print("\",\"active_leader\":\"");
  Serial.print(saMacToString(activeLeaderMac));
  Serial.print("\",\"ground_authenticated\":");
  Serial.print(groundAuthenticated ? "true" : "false");
  Serial.print(",\"active_leader_role\":\"");
  Serial.print(activeLeaderName);
  Serial.print("\",\"leader_elected\":");
  Serial.print(backupLeaderActive ? "true" : "false");
  Serial.print(",\"leader_priority\":");
  Serial.print(activeLeaderPriority);
  Serial.print(",\"ground_session\":\"");
  Serial.print(groundSessionId, HEX);
  Serial.print("\"");
  Serial.println("}");
}

void resetGroundSession() {
  groundAuthenticated = false;
  waitingForGroundSession = false;
  groundSessionId = 0;
  commandCounter = 1;
  leaderTelemetryCounterLast = 0;
  lastTelemetryUptimeMs = 0;
  resetKGlLatency();
  memset(groundSessionKey, 0, sizeof(groundSessionKey));
}

bool groundLinkReadyForCommand(uint8_t flags) {
  if (groundAuthenticated) {
    return true;
  }

  if (flags != 0) {
    Serial.print("{\"node\":\"ground\",\"event\":\"command_deferred\",\"reason\":\"ground_session_not_active\",\"flags\":");
    Serial.print(flags);
    Serial.println("}");
  }
  return false;
}

void sendGroundHelloNudge(bool logEvent = false) {
  SaHelloPacket packet = {};
  uint8_t nonce[SA_NONCE_LEN];
  saRandomBytes(nonce, SA_NONCE_LEN);
  saFillHeader(packet.h, SA_PKT_HELLO, SA_ROLE_GROUND, seqNo++, 0, 0);
  memcpy(packet.leaderNonce, nonce, SA_NONCE_LEN);
  saSignPacket(packet, activeLeaderPsk);

  // The leader MAC is known, so use direct delivery for recoverable auth.
  bool ok = saSendPacket(activeLeaderMac, packet);
  if (ok) {
    groundNudgeQueued++;
  } else {
    groundNudgeQueueFailed++;
  }
  lastGroundHelloNudgeMs = millis();
  if (logEvent) {
    Serial.print("{\"node\":\"ground\",\"event\":\"ground_hello_nudge_sent\",\"to\":\"");
    Serial.print(saMacToString(activeLeaderMac));
    Serial.print("\",\"ok\":");
    Serial.print(ok ? "true" : "false");
    Serial.println("}");
  }
}

void sendGroundAuthReply() {
  SaAuthReplyPacket reply = {};
  saFillHeader(reply.h, SA_PKT_AUTH_REPLY, SA_ROLE_GROUND, seqNo++, 0, 0);
  memcpy(reply.leaderNonce, groundLeaderNonce, SA_NONCE_LEN);
  memcpy(reply.followerNonce, groundNonce, SA_NONCE_LEN);
  saSignPacket(reply, activeLeaderPsk);
  bool ok = saSendPacket(activeLeaderMac, reply);

  Serial.print("{\"node\":\"ground\",\"event\":\"ground_auth_reply_sent\",\"leader\":\"");
  Serial.print(saMacToString(activeLeaderMac));
  Serial.print("\",\"ok\":");
  Serial.print(ok ? "true" : "false");
  Serial.print(",\"role\":\"");
  Serial.print(activeLeaderName);
  Serial.println("\"}");
}

void sendGroundSessionAck() {
  if (!groundAuthenticated || groundSessionId == 0) {
    return;
  }

  SaSessionPacket ack = {};
  saFillHeader(ack.h, SA_PKT_SESSION, SA_ROLE_GROUND, seqNo++, groundSessionId, 0);
  memcpy(ack.leaderNonce, groundLeaderNonce, SA_NONCE_LEN);
  memcpy(ack.followerNonce, groundNonce, SA_NONCE_LEN);
  saSignPacket(ack, groundSessionKey);
  saSendPacket(activeLeaderMac, ack);
}

bool sendCommandToTarget(uint8_t target, uint8_t flags) {
  if (target >= SA_TARGET_COUNT) {
    return false;
  }

  const QuadCommand &command = controlCommands[target];
  SaCommandPacket packet = {};
  packet.sentMs = millis();
  packet.throttle = command.throttle;
  packet.rollDeg10 = command.rollDeg10;
  packet.pitchDeg10 = command.pitchDeg10;
  packet.yawDeg10 = command.yawDeg10;
  packet.altitudeCm = command.altitudeCm;
  packet.armed = command.armed;
  packet.mode = saBuildCommandMode((command.mode & SA_MODE_ALTITUDE_HOLD) != 0,
                                   target);

  bool ok = false;
  if (target == SA_TARGET_MALICIOUS) {
    saFillHeader(packet.h, SA_PKT_COMMAND, SA_ROLE_GROUND, seqNo++, 0,
                 commandCounter++, flags);
    saSignPacket(packet, ATTACK_CONTROL_PSK);
    ok = saSendPacket(MALICIOUS_MAC, packet);
  } else {
    // Target 0 always means the current logical Leader. While the physical
    // follower is promoted, target 1 is deliberately unavailable because no
    // downstream follower exists behind it.
    if (backupLeaderActive && target != SA_TARGET_LEADER) {
      return false;
    }
    if (!groundLinkReadyForCommand(flags)) {
      return false;
    }
    if (flags & SA_CMD_FLAG_REAUTH) {
      leaderTelemetryCounterLast = 0;
      lastTelemetryUptimeMs = 0;
    }
    saFillHeader(packet.h, SA_PKT_COMMAND, SA_ROLE_GROUND, seqNo++, groundSessionId,
                 commandCounter++, flags);
    saSignPacket(packet, groundSessionKey);
    ok = saSendPacket(activeLeaderMac, packet);
    if (ok) {
      recordKGlProbe(packet.h.counter, packet.sentMs);
    }
  }

  if (flags != 0) {
    Serial.print("{\"node\":\"ground\",\"event\":\"target_command_sent\",\"target\":\"");
    Serial.print(controlTargetName(target));
    Serial.print("\",\"flags\":");
    Serial.print(flags);
    Serial.print(",\"ok\":");
    Serial.print(ok ? "true" : "false");
    Serial.println("}");
  }
  // State changes are sent immediately from the serial parser. Count that
  // packet toward the periodic 20 ms cadence so the scheduler does not emit a
  // duplicate command in the next radio slot.
  lastTargetSendMs[target] = millis();
  return ok;
}

void sendAllDisarmNow() {
  for (uint8_t target = 0; target < SA_TARGET_COUNT; ++target) {
    controlCommands[target].armed = 0;
    controlCommands[target].throttle = 0;
  }
  sendCommandToTarget(SA_TARGET_LEADER, SA_CMD_FLAG_DISARM_ALL);
  sendCommandToTarget(SA_TARGET_MALICIOUS, SA_CMD_FLAG_DISARM_ALL);
}

void sendMotorTestToLeader(int motorIdx, int duty, int durationMs = 1000) {
  if (!groundLinkReadyForCommand(SA_CMD_FLAG_MOTOR_TEST)) {
    return;
  }

  SaCommandPacket packet = {};
  saFillHeader(packet.h, SA_PKT_COMMAND, SA_ROLE_GROUND, seqNo++, groundSessionId,
               commandCounter++, SA_CMD_FLAG_MOTOR_TEST);
  packet.sentMs = millis();
  packet.throttle = (int16_t)constrain(duty, 0, 1023);
  packet.rollDeg10 = (int16_t)motorIdx;
  packet.pitchDeg10 = (int16_t)constrain(durationMs, 100, 5000);
  packet.yawDeg10 = 0;
  packet.altitudeCm = 80;
  packet.armed = 1;
  packet.mode = saBuildCommandMode(false, SA_TARGET_LEADER);
  saSignPacket(packet, groundSessionKey);

  bool ok = saSendPacket(activeLeaderMac, packet);
  Serial.print("{\"node\":\"ground\",\"event\":\"motor_test_sent\",\"motor\":");
  Serial.print(motorIdx);
  Serial.print(",\"duty\":");
  Serial.print(duty);
  Serial.print(",\"duration\":");
  Serial.print(durationMs);
  Serial.print(",\"ok\":");
  Serial.print(ok ? "true" : "false");
  Serial.println("}");
}

void sendAttackControl(uint8_t flags) {
  SaCommandPacket packet = {};
  saFillHeader(packet.h, SA_PKT_COMMAND, SA_ROLE_GROUND, seqNo++, 0, commandCounter++, flags);
  // For the Bad-HMAC demonstration, the malicious actor is given only the
  // observable session id, never K_GL. It can match the public header but
  // still cannot produce a valid authentication tag.
  packet.sentMs = (flags & SA_CMD_FLAG_ATTACK_BADTAG) ? groundSessionId : millis();
  packet.throttle = 0;
  packet.altitudeCm = 80;
  packet.mode = saBuildCommandMode(false, SA_TARGET_MALICIOUS);
  packet.armed = 0;
  saSignPacket(packet, ATTACK_CONTROL_PSK);

  bool ok = saSendPacket(MALICIOUS_MAC, packet);
  Serial.print("{\"node\":\"ground\",\"event\":\"attack_control_sent\",\"flags\":");
  Serial.print(flags);
  Serial.print(",\"ok\":");
  Serial.print(ok ? "true" : "false");
  Serial.print(",\"to\":\"");
  Serial.print(saMacToString(MALICIOUS_MAC));
  Serial.println("\"}");
}

void handleLeaderHello(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaHelloPacket)) {
    return;
  }

  SaHelloPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_HELLO)) {
    return;
  }

  const bool primaryHello = saMacEquals(mac, LEADER_MAC) &&
                            packet.h.fromRole == SA_ROLE_LEADER &&
                            (packet.h.flags & SA_HELLO_FLAG_ELECTION) == 0 &&
                            saVerifyPacket(packet, GROUND_PSK);
  const ElectionCandidate *candidate = findElectionCandidate(mac);
  const bool electionHello = candidate != nullptr &&
                             packet.h.fromRole == SA_ROLE_FOLLOWER &&
                             (packet.h.flags & SA_HELLO_FLAG_ELECTION) != 0 &&
                             saVerifyPacket(packet, candidate->psk);
  const uint32_t now = millis();

  if (primaryHello) {
    lastPrimarySeenMs = now;
    if (backupLeaderActive) {
      // The primary has the highest fixed priority. Its signed HELLO ends the
      // temporary election and starts a fresh Ground-Link session.
      selectActiveLeader(LEADER_MAC, SA_ROLE_LEADER, GROUND_PSK, 0,
                         "leader", "primary_returned");
    }
    if (!saMacEquals(activeLeaderMac, LEADER_MAC) ||
        activeLeaderRole != SA_ROLE_LEADER) {
      selectActiveLeader(LEADER_MAC, SA_ROLE_LEADER, GROUND_PSK, 0,
                         "leader", "primary_available");
    }
  } else if (electionHello) {
    if (backupLeaderActive && !saMacEquals(activeLeaderMac, mac)) {
      // Leadership is leased to the first authenticated candidate. A later,
      // lower-priority candidate cannot preempt it mid-flight.
      return;
    }
    const bool startupGraceComplete = now >= ELECTION_STARTUP_GRACE_MS;
    const bool primaryStale = lastPrimarySeenMs == 0 ||
                              now - lastPrimarySeenMs >= ELECTION_PRIMARY_STALE_MS;
    if (!backupLeaderActive && (!startupGraceComplete || !primaryStale)) {
      if (now - lastElectionDecisionLogMs >= 2000) {
        lastElectionDecisionLogMs = now;
        Serial.print("{\"node\":\"ground\",\"event\":\"leader_election_deferred\",\"candidate\":\"");
        Serial.print(candidate->name);
        Serial.println("\",\"reason\":\"primary_lease_active\"}");
      }
      return;
    }
    if (!backupLeaderActive) {
      selectActiveLeader(candidate->mac, SA_ROLE_FOLLOWER, candidate->psk,
                         candidate->priority, candidate->name,
                         "primary_lease_expired");
      Serial.print("{\"node\":\"ground\",\"event\":\"leader_failover_selected\",\"leader\":\"");
      Serial.print(saMacToString(activeLeaderMac));
      Serial.print("\",\"role\":\"");
      Serial.print(activeLeaderName);
      Serial.print("\",\"priority\":");
      Serial.print(activeLeaderPriority);
      Serial.println("}");
    }
  } else {
    return;
  }

  if (!saMacEquals(mac, activeLeaderMac) || packet.h.fromRole != activeLeaderRole) {
    return;
  }
  bool sameHello = memcmp(packet.leaderNonce, groundLeaderNonce, SA_NONCE_LEN) == 0;
  if (groundAuthenticated && sameHello) {
    // The leader may have missed the first acknowledgement. Do not replace a
    // valid nonce pair; simply prove the existing session again.
    sendGroundSessionAck();
    return;
  }

  if (!waitingForGroundSession || !sameHello) {
    memcpy(groundLeaderNonce, packet.leaderNonce, SA_NONCE_LEN);
    saRandomBytes(groundNonce, SA_NONCE_LEN);
    groundAuthenticated = false;
    waitingForGroundSession = true;
    groundSessionId = 0;
    commandCounter = 1;
    leaderTelemetryCounterLast = 0;
    lastTelemetryUptimeMs = 0;
    resetKGlLatency();
    memset(groundSessionKey, 0, sizeof(groundSessionKey));
  }

  // Repeated HELLOs for the same challenge receive the same nonce. This is
  // essential when a packet is retried or arrives twice over ESP-NOW.
  sendGroundAuthReply();
}

void handleGroundSession(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaSessionPacket)) {
    return;
  }

  SaSessionPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_SESSION) ||
      !saMacEquals(mac, activeLeaderMac) ||
      packet.h.fromRole != activeLeaderRole ||
      packet.h.session == 0 ||
      !saVerifyPacket(packet, activeLeaderPsk)) {
    return;
  }
  if (memcmp(packet.leaderNonce, groundLeaderNonce, SA_NONCE_LEN) != 0 ||
      memcmp(packet.followerNonce, groundNonce, SA_NONCE_LEN) != 0) {
    return;
  }

  if (activeLeaderRole == SA_ROLE_LEADER) {
    lastPrimarySeenMs = millis();
  }
  if (groundAuthenticated && packet.h.session == groundSessionId) {
    sendGroundSessionAck();
    return;
  }

  groundSessionId = packet.h.session;
  saDeriveGroundSessionKey(groundSessionKey, activeLeaderPsk, groundNonce,
                           groundLeaderNonce, groundMac, activeLeaderMac,
                           groundSessionId);
  groundAuthenticated = true;
  waitingForGroundSession = false;
  commandCounter = 1;
  leaderTelemetryCounterLast = 0;
  lastTelemetryUptimeMs = 0;
  resetKGlLatency();

  Serial.print("{\"node\":\"ground\",\"event\":\"ground_session_active\",\"leader\":\"");
  Serial.print(saMacToString(activeLeaderMac));
  Serial.print("\",\"session\":\"");
  Serial.print(groundSessionId, HEX);
  Serial.print("\",\"role\":\"");
  Serial.print(activeLeaderName);
  Serial.print("\",\"elected\":");
  Serial.print(backupLeaderActive ? "true" : "false");
  Serial.print(",\"priority\":");
  Serial.print(activeLeaderPriority);
  Serial.println("}");
  sendGroundSessionAck();
}

void handleTelemetry(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaTelemetryPacket)) {
    telemetryRejected++;
    Serial.println("{\"node\":\"ground\",\"event\":\"telemetry_reject\",\"reason\":\"bad_length\"}");
    return;
  }
  SaTelemetryPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (backupLeaderActive && saMacEquals(mac, LEADER_MAC)) {
    // The recovered primary can still be transmitting under its previous
    // session. Drop it quietly; its signed beacon/HELLO is the rejoin signal.
    return;
  }
  bool maliciousPacket =
      saMacEquals(mac, MALICIOUS_MAC) &&
      packet.h.fromRole == SA_ROLE_ATTACKER &&
      packet.h.session == 0;

  if (maliciousPacket) {
    if (!saHeaderLooksValid(packet.h, SA_PKT_TELEMETRY) ||
        !saVerifyPacket(packet, ATTACK_CONTROL_PSK)) {
      telemetryRejected++;
      Serial.println("{\"node\":\"ground\",\"event\":\"telemetry_reject\",\"reason\":\"bad_malicious_hmac\"}");
      return;
    }
    if (packet.h.counter <= maliciousTelemetryCounterLast) {
      if (packet.uptimeMs < lastMaliciousTelemetryUptimeMs) {
        maliciousTelemetryCounterLast = 0;
      } else {
        telemetryRejected++;
        Serial.println("{\"node\":\"ground\",\"event\":\"telemetry_reject\",\"reason\":\"malicious_replay_counter\"}");
        return;
      }
    }
    maliciousTelemetryCounterLast = packet.h.counter;
    lastMaliciousTelemetryUptimeMs = packet.uptimeMs;
  } else {
    bool trustedRole = backupLeaderActive
                           ? packet.h.fromRole == SA_ROLE_FOLLOWER
                           : (packet.h.fromRole == SA_ROLE_LEADER ||
                              packet.h.fromRole == SA_ROLE_FOLLOWER);
    if (!groundAuthenticated || !trustedRole ||
        !saMacEquals(mac, activeLeaderMac) ||
        !saHeaderLooksValid(packet.h, SA_PKT_TELEMETRY) ||
        packet.h.session != groundSessionId ||
        !saVerifyPacket(packet, groundSessionKey)) {
      telemetryRejected++;
      Serial.println("{\"node\":\"ground\",\"event\":\"telemetry_reject\",\"reason\":\"bad_header_or_hmac\"}");
      return;
    }
    if (packet.h.counter <= leaderTelemetryCounterLast) {
      if (packet.uptimeMs < lastTelemetryUptimeMs) {
        leaderTelemetryCounterLast = 0;
      } else {
        telemetryRejected++;
        Serial.println("{\"node\":\"ground\",\"event\":\"telemetry_reject\",\"reason\":\"replay_counter\"}");
        return;
      }
    }
    leaderTelemetryCounterLast = packet.h.counter;
    lastTelemetryUptimeMs = packet.uptimeMs;
    if (!backupLeaderActive) {
      lastPrimarySeenMs = millis();
    }
  }

  telemetryOk++;

  // Only the active Leader endpoint echoes Ground command counters. Relayed
  // normal-Follower telemetry contains Leader->Follower counters instead.
  if (!maliciousPacket &&
      (packet.h.fromRole == SA_ROLE_LEADER || backupLeaderActive)) {
    updateKGlLatency(packet.lastCommandCounter, millis());
  }

  const char *roleName = packet.h.fromRole == SA_ROLE_FOLLOWER
                             ? "follower"
                             : (packet.h.fromRole == SA_ROLE_ATTACKER ? "malicious" : "leader");
  Serial.print("{\"node\":\"ground\",\"event\":\"telemetry\",\"from\":\"");
  Serial.print(roleName);
  Serial.print("\",\"counter\":");
  Serial.print(packet.h.counter);

  if (packet.h.fromRole == SA_ROLE_ATTACKER) {
    // The malicious board is a security-test endpoint. It reports MPU-derived
    // attitude and ToF sensing, but it has no motor/PWM flight telemetry.
    Serial.print(",\"authenticated\":");
    Serial.print(packet.authenticated ? "true" : "false");
    Serial.print(",\"mpu_ok\":");
    Serial.print(packet.mpuOk ? "true" : "false");
    Serial.print(",\"roll_deg\":");
    if (packet.mpuOk) {
      Serial.print(packet.rollDeg10 / 10.0f, 1);
    } else {
      Serial.print("null");
    }
    Serial.print(",\"pitch_deg\":");
    if (packet.mpuOk) {
      Serial.print(packet.pitchDeg10 / 10.0f, 1);
    } else {
      Serial.print("null");
    }
    Serial.print(",\"range_cm\":");
    Serial.print(packet.altitudeCm);
    Serial.print(",\"tof_ok\":");
    Serial.print(packet.tofOk ? "true" : "false");
    Serial.print(",\"tof_status\":");
    Serial.print(packet.tofStatus);
    Serial.print(",\"last_reject\":\"");
    Serial.print(saRejectName(packet.lastReject));
    Serial.println("\"}");
    return;
  }

  Serial.print(",\"last_follower_cmd\":");
  Serial.print(packet.lastCommandCounter);
  Serial.print(",\"promoted_leader\":");
  Serial.print((backupLeaderActive && packet.h.fromRole == SA_ROLE_FOLLOWER)
                   ? "true"
                   : "false");
  Serial.print(",\"leader_priority\":");
  Serial.print(backupLeaderActive ? activeLeaderPriority : 0);
  Serial.print(",\"k_gl_latency_ms\":");
  if (kGlLiveLatencyMs == SA_LATENCY_UNAVAILABLE_MS) {
    Serial.print("null");
  } else {
    Serial.print(kGlLiveLatencyMs);
  }
  Serial.print(",\"k_lf_latency_ms\":");
  if (packet.kLfLatencyMs == SA_LATENCY_UNAVAILABLE_MS) {
    Serial.print("null");
  } else {
    Serial.print(packet.kLfLatencyMs);
  }
  Serial.print(",\"roll_deg\":");
  Serial.print(packet.rollDeg10 / 10.0f, 1);
  Serial.print(",\"pitch_deg\":");
  Serial.print(packet.pitchDeg10 / 10.0f, 1);
  Serial.print(",\"alt_cm\":");
  Serial.print(packet.altitudeCm);
  Serial.print(",\"battery_mv\":");
  Serial.print(packet.batteryMv);
  Serial.print(packet.h.fromRole == SA_ROLE_LEADER
                   ? ",\"follower_authenticated\":"
                   : ",\"authenticated\":");
  Serial.print(packet.authenticated ? "true" : "false");
  Serial.print(",\"mpu_ok\":");
  Serial.print(packet.mpuOk ? "true" : "false");
  Serial.print(",\"tof_ok\":");
  Serial.print(packet.tofOk ? "true" : "false");
  Serial.print(",\"tof_status\":");
  Serial.print(packet.tofStatus);
  Serial.print(",\"motor_output_enabled\":");
  Serial.print(packet.motorOutputEnabled ? "true" : "false");
  Serial.print(",\"last_reject\":\"");
  Serial.print(saRejectName(packet.lastReject));
  Serial.print("\",\"motors\":[");
  for (int i = 0; i < 4; ++i) {
    if (i) Serial.print(",");
    Serial.print(packet.motorDuty[i]);
  }
  Serial.println("]}");
}

void handleRejectReport(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaRejectPacket)) {
    Serial.println("{\"node\":\"ground\",\"event\":\"attack_report_reject\",\"reason\":\"bad_length\"}");
    return;
  }
  SaRejectPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saMacEquals(mac, activeLeaderMac)) {
    return;
  }
  bool validReject = false;
  if (saHeaderLooksValid(packet.h, SA_PKT_REJECT)) {
    if (groundAuthenticated && packet.h.session == groundSessionId) {
      validReject = saVerifyPacket(packet, groundSessionKey);
    } else if (!groundAuthenticated && packet.h.session == 0) {
      validReject = saVerifyPacket(packet, activeLeaderPsk);
    }
  }

  if (!validReject) {
    Serial.println("{\"node\":\"ground\",\"event\":\"attack_report_reject\",\"reason\":\"bad_hmac\"}");
    return;
  }
  attackReports++;
  Serial.print("{\"node\":\"ground\",\"event\":\"attack_blocked\",\"packet\":\"");
  Serial.print(saPacketName(packet.rejectedType));
  Serial.print("\",\"reason\":\"");
  Serial.print(saRejectName(packet.code));
  Serial.print("\",\"seen_counter\":");
  Serial.print(packet.seenCounter);
  Serial.print(",\"offender\":\"");
  Serial.print(saMacToString(packet.offenderMac));
  Serial.println("\"}");
}

void handleBeacon(const uint8_t *mac, const uint8_t *data, int len) {
  if (len != (int)sizeof(SaBeaconPacket)) {
    return;
  }

  SaBeaconPacket packet;
  memcpy(&packet, data, sizeof(packet));
  if (!saHeaderLooksValid(packet.h, SA_PKT_BEACON) ||
      packet.h.fromRole != SA_ROLE_LEADER ||
      !saMacEquals(mac, LEADER_MAC) ||
      !saVerifyPacket(packet, GROUND_PSK)) {
    return;
  }

  lastPrimarySeenMs = millis();
  if (backupLeaderActive) {
    // A signed primary beacon is enough to start deterministic failback even
    // if the returning board still believes its old session is active. Switch
    // the route, then nudge it to create a fresh authenticated session.
    selectActiveLeader(LEADER_MAC, SA_ROLE_LEADER, GROUND_PSK, 0,
                       "leader", "primary_beacon_returned");
    sendGroundHelloNudge(true);
    return;
  }
  Serial.print("{\"node\":\"ground\",\"event\":\"leader_beacon\",\"leader\":\"");
  Serial.print(saMacToString(mac));
  Serial.print("\",\"name\":\"");
  Serial.print(packet.nodeName);
  Serial.print("\",\"uptime_ms\":");
  Serial.print(packet.uptimeMs);
  Serial.println("}");
}

void handleRecv(const uint8_t *mac, const uint8_t *data, int len) {
  if (len < (int)sizeof(SaHeader)) {
    return;
  }
  SaHeader h;
  memcpy(&h, data, sizeof(h));
  if (h.type == SA_PKT_HELLO) {
    handleLeaderHello(mac, data, len);
  } else if (h.type == SA_PKT_SESSION) {
    handleGroundSession(mac, data, len);
  } else if (h.type == SA_PKT_BEACON) {
    handleBeacon(mac, data, len);
  } else if (h.type == SA_PKT_TELEMETRY) {
    handleTelemetry(mac, data, len);
  } else if (h.type == SA_PKT_REJECT) {
    handleRejectReport(mac, data, len);
  } else {
    Serial.print("{\"node\":\"ground\",\"event\":\"rx_unexpected\",\"packet\":\"");
    Serial.print(saPacketName(h.type));
    Serial.print("\",\"from\":\"");
    Serial.print(saMacToString(mac));
    Serial.println("\"}");
  }
}

#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  radioRxFrames++;
  if (!rxQueue.push(info->src_addr, data, len)) {
    radioRxQueueDrops++;
  }
}
#else
void onDataRecv(const uint8_t *mac, const uint8_t *data, int len) {
  radioRxFrames++;
  if (!rxQueue.push(mac, data, len)) {
    radioRxQueueDrops++;
  }
}
#endif

#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
void onDataSent(const wifi_tx_info_t *info, esp_now_send_status_t status) {
  if (info == nullptr || info->des_addr == nullptr ||
      !saMacEquals(info->des_addr, activeLeaderMac)) {
    return;
  }
#else
void onDataSent(const uint8_t *mac, esp_now_send_status_t status) {
  if (mac == nullptr || !saMacEquals(mac, activeLeaderMac)) {
    return;
  }
#endif
  if (status == ESP_NOW_SEND_SUCCESS) {
    leaderTxSuccess++;
  } else {
    leaderTxFailure++;
  }
}

void printRadioDiagnostics() {
  uint8_t actualChannel = saCurrentRadioChannel();
  Serial.print("{\"node\":\"ground\",\"event\":\"ground_radio_probe\",\"rx_frames\":");
  Serial.print(radioRxFrames);
  Serial.print(",\"rx_queue_drops\":");
  Serial.print(radioRxQueueDrops);
  Serial.print(",\"nudge_queued\":");
  Serial.print(groundNudgeQueued);
  Serial.print(",\"nudge_queue_failed\":");
  Serial.print(groundNudgeQueueFailed);
  Serial.print(",\"leader_tx_success\":");
  Serial.print(leaderTxSuccess);
  Serial.print(",\"leader_tx_failure\":");
  Serial.print(leaderTxFailure);
  Serial.print(",\"target_channel\":");
  Serial.print(SA_ESPNOW_CHANNEL);
  Serial.print(",\"actual_channel\":");
  Serial.print(actualChannel);
  Serial.println("}");
}

void serviceRxQueue(uint8_t budget) {
  SaRxFrame frame;
  for (uint8_t i = 0; i < budget && rxQueue.pop(frame); ++i) {
    handleRecv(frame.mac, frame.data, frame.len);
  }
}

void processSerialLine(String line) {
  line.trim();
  if (line.length() == 0) {
    return;
  }

  String lower = line;
  lower.toLowerCase();

  if (lower == "help" || lower == "?") {
    printHelp();
  } else if (lower == "auth") {
    if (groundAuthenticated) {
      if (backupLeaderActive) {
        Serial.println("{\"node\":\"ground\",\"event\":\"auth_unavailable\",\"reason\":\"elected_leader_has_no_downstream_follower\"}");
      } else {
        sendCommandToTarget(SA_TARGET_LEADER, SA_CMD_FLAG_REAUTH);
      }
    } else {
      waitingForGroundSession = true;
      Serial.println("{\"node\":\"ground\",\"event\":\"auth_waiting_for_leader_hello\"}");
      sendGroundHelloNudge(true);
    }
  } else if (lower == "heartbeat") {
    lastPcHeartbeatMs = millis();
  } else if (lower == "land all") {
    for (uint8_t target = 0; target < SA_TARGET_COUNT; ++target) {
      commandSuppressed[target] = true;
    }
    Serial.println("{\"node\":\"ground\",\"event\":\"safe_landing_requested\",\"target\":\"all\"}");
  } else if (lower == "disarm all") {
    lastPcHeartbeatMs = millis();
    sendAllDisarmNow();
    Serial.println("{\"node\":\"ground\",\"event\":\"disarmed_all\"}");
  } else if (lower.startsWith("arm")) {
    int requestedTarget = activeControlTarget;
    sscanf(lower.c_str(), "arm %d", &requestedTarget);
    if (requestedTarget < 0 || requestedTarget >= SA_TARGET_COUNT) {
      Serial.println("{\"node\":\"ground\",\"event\":\"serial_error\",\"reason\":\"invalid_control_target\"}");
      return;
    }
    activeControlTarget = (uint8_t)requestedTarget;
    lastPcHeartbeatMs = millis();
    commandSuppressed[activeControlTarget] = false;
    QuadCommand &command = controlCommands[activeControlTarget];
    bool stateChanged = command.armed == 0;
    command.armed = 1;
    command.throttle = 0;
    if (stateChanged) {
      Serial.print("{\"node\":\"ground\",\"event\":\"armed_requested\",\"target\":\"");
      Serial.print(controlTargetName(activeControlTarget));
      Serial.println("\"}");
      sendCommandToTarget(activeControlTarget);
    }
  } else if (lower.startsWith("disarm")) {
    int requestedTarget = activeControlTarget;
    sscanf(lower.c_str(), "disarm %d", &requestedTarget);
    if (requestedTarget < 0 || requestedTarget >= SA_TARGET_COUNT) {
      Serial.println("{\"node\":\"ground\",\"event\":\"serial_error\",\"reason\":\"invalid_control_target\"}");
      return;
    }
    activeControlTarget = (uint8_t)requestedTarget;
    lastPcHeartbeatMs = millis();
    commandSuppressed[activeControlTarget] = false;
    QuadCommand &command = controlCommands[activeControlTarget];
    bool stateChanged = command.armed != 0 || command.throttle != 0;
    command.armed = 0;
    command.throttle = 0;
    if (stateChanged) {
      Serial.print("{\"node\":\"ground\",\"event\":\"disarmed\",\"target\":\"");
      Serial.print(controlTargetName(activeControlTarget));
      Serial.println("\"}");
      sendCommandToTarget(activeControlTarget);
      // A normal state packet with armed=0 is idempotent. Two paced retries
      // avoid relying on one ESP-NOW transmission when the operator disarms.
      urgentCommandRepeats[activeControlTarget] = 2;
    }
  } else if (lower == "replay" || lower == "attack replay") {
    if (backupLeaderActive) {
      Serial.println("{\"node\":\"ground\",\"event\":\"attack_unavailable\",\"reason\":\"no_downstream_follower\"}");
    } else {
      sendCommandToTarget(SA_TARGET_FOLLOWER, SA_CMD_FLAG_REPLAY_LAST);
    }
  } else if (lower == "attack badtag") {
    sendAttackControl(SA_CMD_FLAG_ATTACK_BADTAG);
  } else if (lower == "attack fakeauth") {
    sendAttackControl(SA_CMD_FLAG_ATTACK_FAKE_AUTH);
  } else if (lower == "attack burst") {
    sendAttackControl(SA_CMD_FLAG_ATTACK_BURST);
  } else if (lower == "attack stop") {
    sendAttackControl(SA_CMD_FLAG_ATTACK_STOP);
  } else if (lower == "status") {
    printStatus();
  } else {
    int motorIdx, testDuty, durationMs = 1000;
    int testMatched = sscanf(lower.c_str(), "motortest %d %d %d", &motorIdx, &testDuty, &durationMs);
    if (testMatched >= 2) {
      sendMotorTestToLeader(motorIdx, testDuty, durationMs);
      return;
    }

    int throttle, roll, pitch, yaw, altitude, mode, target = activeControlTarget;
    int matched = sscanf(lower.c_str(), "cmd %d %d %d %d %d %d %d",
                         &throttle, &roll, &pitch, &yaw, &altitude, &mode,
                         &target);
    if (matched >= 5) {
      if (target < 0 || target >= SA_TARGET_COUNT) {
        Serial.println("{\"node\":\"ground\",\"event\":\"serial_error\",\"reason\":\"invalid_control_target\"}");
        return;
      }
      activeControlTarget = (uint8_t)target;
      lastPcHeartbeatMs = millis();
      commandSuppressed[activeControlTarget] = false;
      QuadCommand &command = controlCommands[activeControlTarget];
      command.throttle = constrain(throttle, 0, 1000);
      command.rollDeg10 = constrain(roll, -300, 300);
      command.pitchDeg10 = constrain(pitch, -300, 300);
      command.yawDeg10 = constrain(yaw, -500, 500);
      command.altitudeCm = constrain(altitude, 10, 200);
      if (matched >= 6) {
        command.mode = mode != 0 ? SA_MODE_ALTITUDE_HOLD : 0;
      }
      sendCommandToTarget(activeControlTarget);
    } else {
      Serial.print("{\"node\":\"ground\",\"event\":\"serial_unknown\",\"line\":\"");
      Serial.print(line);
      Serial.println("\"}");
    }
  }
}

void pollSerial() {
  while (Serial.available() > 0) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      processSerialLine(serialLine);
      serialLine = "";
    } else if (serialLine.length() < 140) {
      serialLine += c;
    }
  }
}

void setup() {
  Serial.setRxBufferSize(1024);
  Serial.begin(SA_SERIAL_BAUD);
  delay(500);
  if (!saInitRadio("ground")) {
    return;
  }
  WiFi.macAddress(groundMac);
  memcpy(activeLeaderMac, LEADER_MAC, 6);
  bool leaderPeerOk = saAddPeer(activeLeaderMac);
  bool electionPeersOk = true;
  for (size_t i = 0; i < ELECTION_CANDIDATE_COUNT; ++i) {
    electionPeersOk = saAddPeer(ELECTION_CANDIDATES[i].mac) && electionPeersOk;
  }
  bool attackerPeerOk = saAddPeer(MALICIOUS_MAC);
  bool broadcastPeerOk = saAddPeer(SA_BROADCAST_MAC);
  esp_now_register_recv_cb(onDataRecv);
  esp_now_register_send_cb(onDataSent);

  Serial.print("{\"node\":\"ground\",\"event\":\"peer_config\",\"leader\":\"");
  Serial.print(saMacToString(LEADER_MAC));
  Serial.print("\",\"active_leader\":\"");
  Serial.print(saMacToString(activeLeaderMac));
  Serial.print("\",\"leader_peer_ok\":");
  Serial.print(leaderPeerOk ? "true" : "false");
  Serial.print(",\"election_candidates\":");
  Serial.print(ELECTION_CANDIDATE_COUNT);
  Serial.print(",\"election_peers_ok\":");
  Serial.print(electionPeersOk ? "true" : "false");
  Serial.print(",\"follower\":\"");
  Serial.print(saMacToString(FOLLOWER_MAC));
  Serial.print("\",\"malicious\":\"");
  Serial.print(saMacToString(MALICIOUS_MAC));
  Serial.print("\",\"malicious_peer_ok\":");
  Serial.print(attackerPeerOk ? "true" : "false");
  Serial.print(",\"broadcast_peer_ok\":");
  Serial.print(broadcastPeerOk ? "true" : "false");
  Serial.println("}");
  saPrintPacketSizes();
  printHelp();
  Serial.println("{\"node\":\"ground\",\"event\":\"waiting_for_leader_hello\"}");
  lastPcHeartbeatMs = millis();
  lastPrimarySeenMs = 0;
}

void loop() {
  pollSerial();
  serviceRxQueue(8);

  uint32_t now = millis();
  if (now - lastSendMs >= RADIO_COMMAND_SLOT_MS) {
    lastSendMs += RADIO_COMMAND_SLOT_MS;
    if (now - lastSendMs > RADIO_COMMAND_SLOT_MS) {
      lastSendMs = now;
    }
    serviceCommandScheduler(now);
  }

  if (now - lastPcHeartbeatMs > PC_HEARTBEAT_TIMEOUT_MS) {
    bool landingStarted = false;
    for (uint8_t target = 0; target < SA_TARGET_COUNT; ++target) {
      if (controlCommands[target].armed && !commandSuppressed[target]) {
        commandSuppressed[target] = true;
        landingStarted = true;
      }
    }
    if (landingStarted) {
      Serial.println("{\"node\":\"ground\",\"event\":\"pc_link_lost_landing\",\"target\":\"all_armed\"}");
    }
  }

  if (!groundAuthenticated && now - lastGroundHelloNudgeMs >= SA_AUTH_RETRY_MS) {
    sendGroundHelloNudge();
  }

  if (!groundAuthenticated && now - lastRadioDiagMs >= 1000) {
    lastRadioDiagMs = now;
    printRadioDiagnostics();
  }
}
