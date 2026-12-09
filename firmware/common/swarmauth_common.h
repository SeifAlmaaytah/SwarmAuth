#pragma once

#include <Arduino.h>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <mbedtls/md.h>
#include <string.h>

#if __has_include(<esp_arduino_version.h>)
#include <esp_arduino_version.h>
#endif

static const uint16_t SA_MAGIC = 0x5341; // "SA"
static const uint8_t SA_VERSION = 1;
static const uint8_t SA_TAG_LEN = 16;
static const uint8_t SA_KEY_LEN = 32;
static const uint8_t SA_NONCE_LEN = 16;

#include "swarmauth_config.h"
static const uint8_t SA_ESPNOW_CHANNEL = 6;
static const uint32_t SA_SERIAL_BAUD = 115200;
// Authentication runs only while disconnected. A short retry keeps a rebooted
// ground bridge discoverable without adding load during normal flight.
static const uint32_t SA_AUTH_RETRY_MS = 500;
// 50 Hz command updates keep manual controls responsive. Telemetry is kept at
// 10 Hz so it cannot contend with the single-core flight loop.
static const uint32_t SA_COMMAND_PERIOD_MS = 20;
static const uint32_t SA_TELEMETRY_PERIOD_MS = 100;
// Allow brief ESP-NOW fades and dashboard scheduling stalls without declaring
// a link loss. Each drone starts its controlled landing 80 ms before this hard
// motor-command timeout, so the flight controller still takes over first.
static const uint32_t SA_COMMAND_TIMEOUT_MS = 1200;
static const uint32_t SA_BEACON_PERIOD_MS = 1000;
static const uint32_t SA_RX_SERVICE_BUDGET_US = 1200;
static const uint32_t SA_REJECT_REPORT_PERIOD_MS = 50;
static const uint16_t SA_ESPNOW_MAX_DATA = 250;
static const uint8_t SA_BROADCAST_MAC[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

#ifndef SA_RX_QUEUE_CAPACITY
#define SA_RX_QUEUE_CAPACITY 32
#endif

enum SaPacketType : uint8_t {
  SA_PKT_HELLO = 1,
  SA_PKT_AUTH_REPLY = 2,
  SA_PKT_SESSION = 3,
  SA_PKT_COMMAND = 4,
  SA_PKT_TELEMETRY = 5,
  SA_PKT_REJECT = 6,
  SA_PKT_BEACON = 7
};

enum SaRole : uint8_t {
  SA_ROLE_GROUND = 0,
  SA_ROLE_LEADER = 1,
  SA_ROLE_FOLLOWER = 2,
  SA_ROLE_ATTACKER = 9
};

static const uint8_t SA_CMD_FLAG_REAUTH = 0x01;
static const uint8_t SA_CMD_FLAG_REPLAY_LAST = 0x02;
static const uint8_t SA_CMD_FLAG_DISARM_ALL = 0x04;
static const uint8_t SA_CMD_FLAG_MOTOR_TEST = 0x08;
static const uint8_t SA_CMD_FLAG_ATTACK_BADTAG = 0x10;
static const uint8_t SA_CMD_FLAG_ATTACK_FAKE_AUTH = 0x20;
static const uint8_t SA_CMD_FLAG_ATTACK_BURST = 0x40;
static const uint8_t SA_CMD_FLAG_ATTACK_STOP = 0x80;

// HELLO packets carrying this flag are leadership candidates, not ordinary
// leader discovery. The ground bridge still requires an allowlisted MAC and a
// candidate-specific PSK before it can accept the candidate.
static const uint8_t SA_HELLO_FLAG_ELECTION = 0x01;

static const uint8_t SA_MODE_ALTITUDE_HOLD = 0x01;
// A fresh authenticated marker sent immediately before the classroom replay
// demonstration. Receivers silently discard ordinary stale/duplicate frames;
// only a stale command following this marker is reported as an attack demo.
static const uint8_t SA_MODE_REPLAY_PROBE = 0x02;
static const uint16_t SA_LATENCY_UNAVAILABLE_MS = 0xFFFF;
static const uint8_t SA_MODE_TARGET_SHIFT = 4;
static const uint8_t SA_MODE_TARGET_MASK = 0x30;

enum SaControlTarget : uint8_t {
  SA_TARGET_LEADER = 0,
  SA_TARGET_FOLLOWER = 1,
  SA_TARGET_MALICIOUS = 2,
  SA_TARGET_COUNT = 3
};

static inline uint8_t saBuildCommandMode(bool altitudeHold, uint8_t target) {
  return (altitudeHold ? SA_MODE_ALTITUDE_HOLD : 0) |
         ((target << SA_MODE_TARGET_SHIFT) & SA_MODE_TARGET_MASK);
}

static inline uint8_t saCommandTarget(uint8_t mode) {
  return (mode & SA_MODE_TARGET_MASK) >> SA_MODE_TARGET_SHIFT;
}

enum SaRejectCode : uint8_t {
  SA_REJECT_UNKNOWN_PEER = 1,
  SA_REJECT_BAD_HEADER = 2,
  SA_REJECT_BAD_TAG = 3,
  SA_REJECT_BAD_SESSION = 4,
  SA_REJECT_REPLAY = 5,
  SA_REJECT_NOT_AUTHENTICATED = 6,
  SA_REJECT_BAD_LENGTH = 7
};

struct __attribute__((packed)) SaHeader {
  uint16_t magic;
  uint8_t version;
  uint8_t type;
  uint32_t seq;
  uint32_t session;
  uint32_t counter;
  uint8_t fromRole;
  uint8_t flags;
};

struct __attribute__((packed)) SaHelloPacket {
  SaHeader h;
  uint8_t leaderNonce[SA_NONCE_LEN];
  uint8_t tag[SA_TAG_LEN];
};

struct __attribute__((packed)) SaAuthReplyPacket {
  SaHeader h;
  uint8_t leaderNonce[SA_NONCE_LEN];
  uint8_t followerNonce[SA_NONCE_LEN];
  uint8_t tag[SA_TAG_LEN];
};

struct __attribute__((packed)) SaSessionPacket {
  SaHeader h;
  uint8_t leaderNonce[SA_NONCE_LEN];
  uint8_t followerNonce[SA_NONCE_LEN];
  uint8_t tag[SA_TAG_LEN];
};

struct __attribute__((packed)) SaCommandPacket {
  SaHeader h;
  uint32_t sentMs;
  int16_t throttle;   // 0..1000
  int16_t rollDeg10;  // desired roll angle * 10
  int16_t pitchDeg10; // desired pitch angle * 10
  int16_t yawDeg10;   // desired yaw-rate proxy * 10
  int16_t altitudeCm; // target altitude when altitude hold is enabled
  uint8_t armed;
  uint8_t mode;       // bit0 altitude hold; bits4..5 control target
  uint8_t tag[SA_TAG_LEN];
};

struct __attribute__((packed)) SaTelemetryPacket {
  SaHeader h;
  uint32_t uptimeMs;
  uint32_t lastCommandCounter;
  int16_t rollDeg10;
  int16_t pitchDeg10;
  int16_t yawRateDeg10;
  int16_t altitudeCm;
  uint16_t batteryMv;
  uint16_t motorDuty[4];
  uint8_t authenticated;
  uint8_t lastReject;
  uint8_t mpuOk;
  uint8_t tofOk;
  uint8_t motorOutputEnabled;
  uint8_t tofStatus; // VL53L0X status; 252 held, 253 stale, 254 I2C fault, 255 waiting
  uint16_t kGlLatencyMs; // live Ground -> Leader -> Ground command acknowledgement RTT
  uint16_t kLfLatencyMs; // live Leader -> Follower -> Leader acknowledgement RTT
  uint8_t tag[SA_TAG_LEN];
};

static inline uint16_t saMeasuredLatencyMs(uint32_t startedMs,
                                           uint32_t completedMs) {
  if (startedMs == 0) {
    return SA_LATENCY_UNAVAILABLE_MS;
  }
  const uint32_t elapsed = completedMs - startedMs;
  return elapsed >= SA_LATENCY_UNAVAILABLE_MS
             ? SA_LATENCY_UNAVAILABLE_MS - 1
             : (uint16_t)elapsed;
}

struct __attribute__((packed)) SaRejectPacket {
  SaHeader h;
  uint8_t rejectedType;
  uint8_t code;
  uint32_t seenCounter;
  uint8_t offenderMac[6];
  uint8_t tag[SA_TAG_LEN];
};

struct __attribute__((packed)) SaBeaconPacket {
  SaHeader h;
  uint32_t uptimeMs;
  uint8_t mac[6];
  char nodeName[16];
  uint8_t tag[SA_TAG_LEN];
};

struct SaRxFrame {
  uint8_t mac[6];
  uint16_t len;
  uint8_t data[SA_ESPNOW_MAX_DATA];
};

class SaRxQueue {
public:
  bool push(const uint8_t *mac, const uint8_t *data, int len) {
    if (len < 0 || len > SA_ESPNOW_MAX_DATA) {
      portENTER_CRITICAL(&mux);
      droppedCount++;
      portEXIT_CRITICAL(&mux);
      return false;
    }

    portENTER_CRITICAL(&mux);
    uint8_t nextHead = (head + 1) % SA_RX_QUEUE_CAPACITY;
    if (nextHead == tail) {
      droppedCount++;
      portEXIT_CRITICAL(&mux);
      return false;
    }

    memcpy(frames[head].mac, mac, 6);
    frames[head].len = (uint16_t)len;
    memcpy(frames[head].data, data, len);
    head = nextHead;
    portEXIT_CRITICAL(&mux);
    return true;
  }

  bool pop(SaRxFrame &out) {
    portENTER_CRITICAL(&mux);
    if (tail == head) {
      portEXIT_CRITICAL(&mux);
      return false;
    }

    memcpy(&out, &frames[tail], sizeof(out));
    tail = (tail + 1) % SA_RX_QUEUE_CAPACITY;
    portEXIT_CRITICAL(&mux);
    return true;
  }

  uint32_t dropped() const {
    return droppedCount;
  }

private:
  SaRxFrame frames[SA_RX_QUEUE_CAPACITY];
  volatile uint8_t head = 0;
  volatile uint8_t tail = 0;
  volatile uint32_t droppedCount = 0;
  portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
};

static inline void saFillHeader(SaHeader &h, uint8_t type, uint8_t role, uint32_t seq,
                                uint32_t session, uint32_t counter, uint8_t flags = 0) {
  h.magic = SA_MAGIC;
  h.version = SA_VERSION;
  h.type = type;
  h.seq = seq;
  h.session = session;
  h.counter = counter;
  h.fromRole = role;
  h.flags = flags;
}

static inline bool saHeaderLooksValid(const SaHeader &h, uint8_t expectedType) {
  return h.magic == SA_MAGIC && h.version == SA_VERSION && h.type == expectedType;
}

static inline void saRandomBytes(uint8_t *out, size_t len) {
  for (size_t i = 0; i < len; i += 4) {
    uint32_t r = esp_random();
    size_t chunk = min((size_t)4, len - i);
    memcpy(out + i, &r, chunk);
  }
}

static inline bool saMacEquals(const uint8_t *a, const uint8_t *b) {
  return memcmp(a, b, 6) == 0;
}

static inline String saMacToString(const uint8_t mac[6]) {
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return String(buf);
}

static inline const char *saPacketName(uint8_t type) {
  switch (type) {
    case SA_PKT_HELLO: return "HELLO";
    case SA_PKT_AUTH_REPLY: return "AUTH_REPLY";
    case SA_PKT_SESSION: return "SESSION";
    case SA_PKT_COMMAND: return "COMMAND";
    case SA_PKT_TELEMETRY: return "TELEMETRY";
    case SA_PKT_REJECT: return "REJECT";
    case SA_PKT_BEACON: return "BEACON";
    default: return "UNKNOWN";
  }
}

static inline const char *saRejectName(uint8_t code) {
  switch (code) {
    case 0: return "NONE";
    case SA_REJECT_UNKNOWN_PEER: return "UNKNOWN_PEER";
    case SA_REJECT_BAD_HEADER: return "BAD_HEADER";
    case SA_REJECT_BAD_TAG: return "BAD_HMAC_TAG";
    case SA_REJECT_BAD_SESSION: return "BAD_SESSION";
    case SA_REJECT_REPLAY: return "REPLAY_COUNTER";
    case SA_REJECT_NOT_AUTHENTICATED: return "NOT_AUTHENTICATED";
    case SA_REJECT_BAD_LENGTH: return "BAD_LENGTH";
    default: return "UNKNOWN_REASON";
  }
}

static inline bool saConstantTimeEqual(const uint8_t *a, const uint8_t *b, size_t len) {
  volatile uint8_t diff = 0;
  for (size_t i = 0; i < len; ++i) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

static inline bool saHmacSha256(const uint8_t key[SA_KEY_LEN], const uint8_t *data,
                                size_t len, uint8_t out32[32]) {
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (info == nullptr) {
    return false;
  }
  return mbedtls_md_hmac(info, key, SA_KEY_LEN, data, len, out32) == 0;
}

template <typename PacketT>
static inline bool saSignPacket(PacketT &packet, const uint8_t key[SA_KEY_LEN]) {
  uint8_t digest[32];
  memset(reinterpret_cast<uint8_t *>(&packet) + sizeof(PacketT) - SA_TAG_LEN, 0, SA_TAG_LEN);
  if (!saHmacSha256(key, reinterpret_cast<const uint8_t *>(&packet),
                    sizeof(PacketT) - SA_TAG_LEN, digest)) {
    return false;
  }
  memcpy(reinterpret_cast<uint8_t *>(&packet) + sizeof(PacketT) - SA_TAG_LEN,
         digest, SA_TAG_LEN);
  return true;
}

template <typename PacketT>
static inline bool saVerifyPacket(const PacketT &packet, const uint8_t key[SA_KEY_LEN]) {
  uint8_t digest[32];
  if (!saHmacSha256(key, reinterpret_cast<const uint8_t *>(&packet),
                   sizeof(PacketT) - SA_TAG_LEN, digest)) {
    return false;
  }
  const uint8_t *tag = reinterpret_cast<const uint8_t *>(&packet) + sizeof(PacketT) - SA_TAG_LEN;
  return saConstantTimeEqual(tag, digest, SA_TAG_LEN);
}

static inline void saDeriveSessionKey(uint8_t sessionKey[SA_KEY_LEN],
                                      const uint8_t psk[SA_KEY_LEN],
                                      const uint8_t leaderNonce[SA_NONCE_LEN],
                                      const uint8_t followerNonce[SA_NONCE_LEN],
                                      const uint8_t leaderMac[6],
                                      const uint8_t followerMac[6],
                                      uint32_t sessionId) {
  struct __attribute__((packed)) Context {
    char label[12];
    uint8_t leaderNonce[SA_NONCE_LEN];
    uint8_t followerNonce[SA_NONCE_LEN];
    uint8_t leaderMac[6];
    uint8_t followerMac[6];
    uint32_t sessionId;
  } ctx;

  memcpy(ctx.label, "SwarmAuth1", 11);
  ctx.label[11] = 0;
  memcpy(ctx.leaderNonce, leaderNonce, SA_NONCE_LEN);
  memcpy(ctx.followerNonce, followerNonce, SA_NONCE_LEN);
  memcpy(ctx.leaderMac, leaderMac, 6);
  memcpy(ctx.followerMac, followerMac, 6);
  ctx.sessionId = sessionId;

  saHmacSha256(psk, reinterpret_cast<const uint8_t *>(&ctx), sizeof(ctx), sessionKey);
}

static inline void saDeriveGroundSessionKey(uint8_t sessionKey[SA_KEY_LEN],
                                            const uint8_t psk[SA_KEY_LEN],
                                            const uint8_t groundNonce[SA_NONCE_LEN],
                                            const uint8_t leaderNonce[SA_NONCE_LEN],
                                            const uint8_t groundMac[6],
                                            const uint8_t leaderMac[6],
                                            uint32_t sessionId) {
  struct __attribute__((packed)) Context {
    char label[12];
    uint8_t groundNonce[SA_NONCE_LEN];
    uint8_t leaderNonce[SA_NONCE_LEN];
    uint8_t groundMac[6];
    uint8_t leaderMac[6];
    uint32_t sessionId;
  } ctx;

  memcpy(ctx.label, "SwarmAuth1", 11);
  ctx.label[11] = 0;
  memcpy(ctx.groundNonce, groundNonce, SA_NONCE_LEN);
  memcpy(ctx.leaderNonce, leaderNonce, SA_NONCE_LEN);
  memcpy(ctx.groundMac, groundMac, 6);
  memcpy(ctx.leaderMac, leaderMac, 6);
  ctx.sessionId = sessionId;

  saHmacSha256(psk, reinterpret_cast<const uint8_t *>(&ctx), sizeof(ctx), sessionKey);
}

static inline uint8_t saCurrentRadioChannel() {
  uint8_t channel = 0;
  wifi_second_chan_t secondChannel = WIFI_SECOND_CHAN_NONE;
  if (esp_wifi_get_channel(&channel, &secondChannel) != ESP_OK) {
    return 0;
  }
  return channel;
}

static inline bool saForceRadioChannel(uint8_t *actualChannel = nullptr) {
  uint8_t current = saCurrentRadioChannel();
  for (uint8_t attempt = 0;
       attempt < 3 && current != SA_ESPNOW_CHANNEL;
       ++attempt) {
    // ESP32 can ignore a channel change while disconnected unless
    // promiscuous mode is enabled briefly around the request.
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(SA_ESPNOW_CHANNEL, WIFI_SECOND_CHAN_NONE);
    esp_wifi_set_promiscuous(false);
    delay(20);
    current = saCurrentRadioChannel();
  }
  if (actualChannel != nullptr) {
    *actualChannel = current;
  }
  return current == SA_ESPNOW_CHANNEL;
}

static inline bool saInitRadio(const char *nodeName, const uint8_t *optionalStaMac = nullptr) {
  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.disconnect(false, true);
  delay(100);

  WiFi.setTxPower(WIFI_POWER_8_5dBm);
  esp_wifi_set_ps(WIFI_PS_NONE);

  if (optionalStaMac != nullptr) {
    esp_wifi_set_mac(WIFI_IF_STA, const_cast<uint8_t *>(optionalStaMac));
  }

  esp_err_t espNowInitResult = esp_now_init();
  if (espNowInitResult != ESP_OK) {
    Serial.print("{\"node\":\"radio\",\"event\":\"esp_now_init_failed\",\"code\":");
    Serial.print((int)espNowInitResult);
    Serial.println("}");
    // Leave the stack clean so a caller can retry instead of remaining
    // permanently radio-silent after one transient initialization failure.
    esp_now_deinit();
    return false;
  }

  // Force and verify the channel. Runtime link diagnostics repeat this check
  // on the Leader while it is waiting for Ground.
  uint8_t actualChan = 0;
  bool channelOk = saForceRadioChannel(&actualChan);

  Serial.print("{\"node\":\"");
  Serial.print(nodeName);
  Serial.print("\",\"event\":\"boot\",\"mac\":\"");
  Serial.print(WiFi.macAddress());
  Serial.print("\",\"target_channel\":");
  Serial.print(SA_ESPNOW_CHANNEL);
  Serial.print(",\"actual_channel\":");
  Serial.print(actualChan);
  Serial.print(",\"channel_ok\":");
  Serial.print(channelOk ? "true" : "false");
  Serial.println("}");
  return true;
}

static inline bool saAddPeer(const uint8_t peerMac[6]) {
  if (esp_now_is_peer_exist(peerMac)) {
    esp_now_del_peer(peerMac);
  }

  esp_now_peer_info_t peer = {};
  memcpy(peer.peer_addr, peerMac, 6);
  peer.channel = 0;  // 0 = use current operating channel (avoids mismatch errors)
  peer.ifidx = WIFI_IF_STA;
  peer.encrypt = false;

  return esp_now_add_peer(&peer) == ESP_OK;
}

template <typename PacketT>
static inline bool saSendPacket(const uint8_t peerMac[6], const PacketT &packet) {
  return esp_now_send(peerMac, reinterpret_cast<const uint8_t *>(&packet),
                      sizeof(PacketT)) == ESP_OK;
}

static inline void saPrintPacketSizes() {
  Serial.print("{\"event\":\"packet_sizes\",\"hello\":");
  Serial.print(sizeof(SaHelloPacket));
  Serial.print(",\"auth_reply\":");
  Serial.print(sizeof(SaAuthReplyPacket));
  Serial.print(",\"session\":");
  Serial.print(sizeof(SaSessionPacket));
  Serial.print(",\"command\":");
  Serial.print(sizeof(SaCommandPacket));
  Serial.print(",\"telemetry\":");
  Serial.print(sizeof(SaTelemetryPacket));
  Serial.print(",\"reject\":");
  Serial.print(sizeof(SaRejectPacket));
  Serial.print(",\"beacon\":");
  Serial.print(sizeof(SaBeaconPacket));
  Serial.println("}");
}
