const CONTROL_TARGETS = ["leader", "follower", "malicious"];
const FLIGHT_TARGETS = ["leader", "follower"];
const TARGET_LABELS = { leader: "Leader", follower: "Follower", malicious: "Malicious" };
const LINK_ACTIVE_MS = 1500;
const ATTACK_COMMANDS = new Set([
  "replay",
  "attack badtag",
  "attack fakeauth",
  "attack burst",
  "attack stop",
]);

function createTargetState(controlTarget) {
  return {
    throttle: 0,
    rollDeg10: 0,
    pitchDeg10: 0,
    yawDeg10: 0,
    altitudeCm: 80,
    altitudeHold: 0,
    armed: false,
    visionEnabled: false,
    controlTarget,
  };
}

const targetStates = Object.fromEntries(
  CONTROL_TARGETS.map((target) => [target, createTargetState(target)]),
);
const targetRawAxes = Object.fromEntries(
  CONTROL_TARGETS.map((target) => [target, { rollDeg10: 0, pitchDeg10: 0, yawDeg10: 0 }]),
);
const targetVisionCorrections = Object.fromEntries(
  CONTROL_TARGETS.map((target) => [target, {
    rollDeg10: 0,
    pitchDeg10: 0,
    lastSeen: 0,
    valid: false,
  }]),
);

let activeTarget = "leader";
let state = targetStates[activeTarget];
let rawAxes = targetRawAxes[activeTarget];
let visionCorrection = targetVisionCorrections[activeTarget];
let activeLinks = {};
let eventHistory = [];
let electedLeaderActive = false;
let selectionVersion = 0;
let commandStateHydrated = false;

const visionTracker = {
  tracks: Object.fromEntries(
    FLIGHT_TARGETS.map((target) => [target, {
      registered: false,
      centerX: 0,
      centerY: 0,
      targetX: 0,
      targetY: 0,
      velocityX: 0,
      velocityY: 0,
      markerSize: 0,
      confidence: 0,
      matchedFrames: 0,
      offlineSince: 0,
      lastSeen: 0,
    }]),
  ),
  registrationIndex: 0,
  candidateX: 0,
  candidateY: 0,
  candidateSize: 0,
  candidateTarget: null,
  candidateFrames: 0,
  lastStatusMs: 0,
  lastFrameMs: 0,
};

const buttonMap = new Map([
  [0, ["A", "auth", "start normal authentication"]],
  [1, ["B", "replay", "replay a valid old follower command"]],
  [2, ["X", "attack badtag", "tamper a command so HMAC fails"]],
  [3, ["Y", "attack fakeauth", "fake authentication payload"]],
  [4, ["LB", "attack burst", "start bounded unauthorized burst"]],
  [5, ["RB", "attack stop", "stop malicious burst"]],
  [8, ["Select", "toggle_arm", "toggle arm or disarm"]],
  [9, ["Start", "arm", "arm command path"]],
]);

const els = {};
let previousButtons = [];
let lastGamepadPoll = 0;
let stream = null;
let cameraFrame = null;
let cameraViewOpen = false;

const MOTOR_LABELS = [
  "GPIO0 FL CCW",
  "GPIO1 FR CW",
  "GPIO3 RL CW",
  "GPIO10 RR CCW",
];
// Firmware command 1000 maps to the full 10-bit LEDC range.
const MOTOR_PWM_LIMIT = 1023;

const TOF_STATUS_LABELS = new Map([
  [0, "Range OK"],
  [1, "Sigma fail"],
  [2, "Signal weak"],
  [3, "Too close"],
  [4, "Phase fail"],
  [5, "Sensor fault"],
  [252, "Holding last range"],
  [253, "Stale"],
  [254, "I2C fault"],
  [255, "Waiting"],
]);

const GAMEPAD_POLL_MS = 16;
const GAMEPAD_DEADZONE = 0.18;
const MAX_VISIBLE_EVENTS = 250;
const CHART_MAX_POINTS = 100;
const telemetryHistory = {
  leader: [],
  follower: [],
};
const GAMEPAD_EXPO = 0.35;
const GAMEPAD_AXIS_LOCK_MIN = 0.24;
const GAMEPAD_AXIS_LOCK_RATIO = 0.55;
const GAMEPAD_DPAD_THRESHOLD = 0.5;
const GAMEPAD_ROLL_MAX_DEG10 = 220;
const GAMEPAD_PITCH_MAX_DEG10 = 220;
const GAMEPAD_YAW_MAX_DEG10 = 330;
const GAMEPAD_ROLL_SLEW_DEG10_PER_SEC = 1550;
const GAMEPAD_PITCH_SLEW_DEG10_PER_SEC = 1550;
const GAMEPAD_YAW_SLEW_DEG10_PER_SEC = 2300;
const GAMEPAD_THROTTLE_UP_PER_SEC = 420;
// Keep takeoff deliberate, but let a full downward command remove 30% thrust
// in about 0.3 seconds when the craft is climbing too quickly.
const GAMEPAD_THROTTLE_DOWN_PER_SEC = 1000;
const GAMEPAD_ALTITUDE_RATE_CM_PER_SEC = 35;
const VISION_SCAN_STEP = 3;
const VISION_PROCESS_INTERVAL_MS = 33;
const VISION_CALIBRATION_FRAMES = 10;
const VISION_CENTER_ALPHA = 0.48;
const VISION_VELOCITY_ALPHA = 0.28;
const VISION_ERROR_DEADBAND = 0.032;
const VISION_POSITION_GAIN_DEG10 = 170;
const VISION_VELOCITY_DAMP_DEG10 = 42;
const VISION_CORRECTION_LIMIT_DEG10 = 180;
const VISION_CORRECTION_SLEW_DEG10_PER_SEC = 520;
const VISION_TRACK_GATE_PX = 125;
const VISION_TRACK_MIN_CONFIDENCE = 0.58;
const VISION_LOST_COAST_MS = 110;
const VISION_LOST_RESET_MS = 300;
const VISION_REACQUIRE_RESET_MS = 1200;

function byId(id) {
  return document.getElementById(id);
}

function initElements() {
  [
    "serialPill",
    "portSelect",
    "autoConnectBtn",
    "disconnectBtn",
    "authMetric",
    "authMetricLabel",
    "leaderLinkCard",
    "leaderLinkLabel",
    "leaderLinkMetric",
    "leaderLinkAge",
    "followerLinkCard",
    "followerLinkLabel",
    "followerLinkMetric",
    "followerLinkAge",
    "maliciousLinkCard",
    "maliciousLinkMetric",
    "maliciousLinkAge",
    "kGlLatencyMetric",
    "kLfLatencyMetric",
    "attackMetric",
    "telemetryMetric",
    "protocolSummary",
    "protocolName",
    "protocolTransport",
    "wifiChannel",
    "groundLinkState",
    "swarmLinkState",
    "attitudePidState",
    "groundSessionValue",
    "leaderElectionState",
    "commandRate",
    "telemetryRate",
    "flightLoopRate",
    "groundMacValue",
    "leaderMacValue",
    "serialNoiseValue",
    "commandSummary",
    "commandPanel",
    "commandPanelTitle",
    "targetLeaderBox",
    "targetLeader",
    "targetLeaderTitle",
    "targetLeaderRoute",
    "targetFollowerBox",
    "targetFollower",
    "targetFollowerTitle",
    "targetFollowerRoute",
    "targetMaliciousBox",
    "targetMalicious",
    "altitudeHoldToggle",
    "visionToggle",
    "authBtn",
    "armBtn",
    "disarmBtn",
    "throttle",
    "roll",
    "pitch",
    "yaw",
    "altitude",
    "throttleValue",
    "rollValue",
    "pitchValue",
    "yawValue",
    "altitudeValue",
    "lastAttack",
    "attackGrid",
    "gamepadName",
    "gamepadState",
    "cameraPanel",
    "cameraToggleBtn",
    "cameraCalibrateBtn",
    "visionInvertX",
    "visionInvertY",
    "cameraBody",
    "cameraBtn",
    "cameraVideo",
    "cameraCanvas",
    "visionStatus",
    "visionLeaderIdentity",
    "visionFollowerIdentity",
    "leaderAuth",
    "leaderCardTitle",
    "leaderAlt",
    "leaderRoll",
    "leaderPitch",
    "leaderReject",
    "leaderMpu",
    "leaderTof",
    "leaderPwm",
    "leaderMotors",
    "followerAuth",
    "followerCardTitle",
    "followerAlt",
    "followerRoll",
    "followerPitch",
    "followerReject",
    "followerMpu",
    "followerTof",
    "followerPwm",
    "followerMotors",
    "maliciousAuth",
    "maliciousReject",
    "maliciousMpu",
    "maliciousRoll",
    "maliciousPitch",
    "maliciousRange",
    "maliciousTof",
    "packetSizes",
    "eventList",
    "telemetryChart",
    "chartSubtitle",
    "navFlightBtn",
    "flightPage",
  ].forEach((id) => {
    els[id] = byId(id);
  });
}

function clamp(value, low, high) {
  return Math.max(low, Math.min(high, value));
}

function formatDeg10(value) {
  return `${(value / 10).toFixed(1)} deg`;
}

function slewToward(current, target, maxDelta) {
  if (Math.abs(target - current) <= maxDelta) return target;
  return current + Math.sign(target - current) * maxDelta;
}

function shapeAxis(value, threshold = GAMEPAD_DEADZONE, expo = GAMEPAD_EXPO) {
  const clamped = clamp(value, -1, 1);
  const magnitude = Math.abs(clamped);
  if (magnitude < threshold) return 0;
  const scaled = (magnitude - threshold) / (1 - threshold);
  const curved = scaled * ((1 - expo) + expo * scaled * scaled);
  return Math.sign(clamped) * curved;
}

function isolateStick(x, y) {
  const absX = Math.abs(x);
  const absY = Math.abs(y);
  let filteredX = x;
  let filteredY = y;

  if (absY >= GAMEPAD_AXIS_LOCK_MIN && absX <= absY * GAMEPAD_AXIS_LOCK_RATIO) {
    filteredX = 0;
  }
  if (absX >= GAMEPAD_AXIS_LOCK_MIN && absY <= absX * GAMEPAD_AXIS_LOCK_RATIO) {
    filteredY = 0;
  }

  return [filteredX, filteredY];
}

function dpadAltitudeDirection(pad) {
  const axisY = pad.axes[7] || 0;
  const buttonUp = Boolean(pad.buttons[12]?.pressed);
  const buttonDown = Boolean(pad.buttons[13]?.pressed);
  let direction = 0;

  if (axisY < -GAMEPAD_DPAD_THRESHOLD || buttonUp) {
    direction += 1;
  }
  if (axisY > GAMEPAD_DPAD_THRESHOLD || buttonDown) {
    direction -= 1;
  }

  return clamp(direction, -1, 1);
}

function axisToDeg10(value, maxAbsDeg10) {
  return Math.round(shapeAxis(value) * maxAbsDeg10);
}

function refreshAttitudeCommand(target = activeTarget) {
  const targetState = targetStates[target];
  const axes = targetRawAxes[target];
  const correction = targetVisionCorrections[target];
  const useVision = targetState.visionEnabled && correction.valid;
  targetState.rollDeg10 = clamp(
    Math.round(axes.rollDeg10 + (useVision ? correction.rollDeg10 : 0)),
    -300,
    300,
  );
  targetState.pitchDeg10 = clamp(
    Math.round(axes.pitchDeg10 + (useVision ? correction.pitchDeg10 : 0)),
    -300,
    300,
  );
  targetState.yawDeg10 = clamp(Math.round(axes.yawDeg10), -500, 500);
}

function postJson(url, payload) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  })
    .then((response) => response.json())
    .catch((error) => {
      pushLocalEvent(`Network request failed: ${error.message}`, "warn");
      return { ok: false, error: error.message };
    });
}

function performAutoFlight() {
  state.altitudeHold = 1;
  state.altitudeCm = parseInt(els.altitude.value, 10);
  sendCommand("arm");
  state.armed = 1;

  let rampMs = 0;
  const autoInterval = setInterval(() => {
    rampMs += 50;
    if (rampMs <= 1500) {
      state.throttle = Math.round(550 * (rampMs / 1500));
    } else {
      clearInterval(autoInterval);
    }
  }, 50);
  pushLocalEvent(`Auto Flight: ramping throttle and climbing to ${state.altitudeCm}cm`);
}

function sendCommand(command) {
  if (activeTarget === "malicious" && !ATTACK_COMMANDS.has(command)) {
    return false;
  }
  if (command === "autoflight") {
    performAutoFlight();
    return true;
  }
  if (ATTACK_COMMANDS.has(command) && !attacksEnabled()) {
    pushLocalEvent("Select the connected Malicious drone to use attack controls", "warn");
    return false;
  }
  if (command === "toggle_arm") {
    return sendCommand(state.armed ? "disarm" : "arm");
  }

  if (command === "arm") {
    state.armed = true;
    state.throttle = 0;
    syncControlsFromState();
    sendState(true);
  } else if (command === "disarm") {
    state.armed = false;
    state.throttle = 0;
    syncControlsFromState();
    sendState(true);
  }
  if (ATTACK_COMMANDS.has(command)) {
    els.lastAttack.textContent = `Sent ${command}`;
  }
  postJson("/api/command", { command, controlTarget: activeTarget });
  renderCommand();
  return true;
}

function attacksEnabled() {
  return activeTarget === "malicious" && Boolean(activeLinks.malicious?.active);
}

function updateAttackControls() {
  const enabled = attacksEnabled();
  document.querySelectorAll(".attack-grid button").forEach((button) => {
    button.disabled = !enabled;
  });
  els.attackGrid?.classList.toggle("unavailable", !enabled);
  els.attackGrid?.setAttribute("aria-disabled", String(!enabled));
  if (!enabled) {
    els.lastAttack.textContent = "Select connected Malicious drone";
  } else if (els.lastAttack.textContent === "Select connected Malicious drone") {
    els.lastAttack.textContent = "Malicious controls ready";
  }
}

const lastSentStateByTarget = Object.fromEntries(CONTROL_TARGETS.map((target) => [target, ""]));
const pendingStatePayloads = new Map();
let stateRequestInFlight = false;

function statePayload(target) {
  const targetState = targetStates[target];
  return {
    throttle: targetState.throttle,
    rollDeg10: targetState.rollDeg10,
    pitchDeg10: targetState.pitchDeg10,
    yawDeg10: targetState.yawDeg10,
    altitudeCm: targetState.altitudeCm,
    altitudeHold: targetState.altitudeHold,
    armed: targetState.armed,
    visionEnabled: targetState.visionEnabled,
    controlTarget: target,
    activeSelection: target === activeTarget,
    selectionVersion,
  };
}

function flushStateQueue() {
  if (stateRequestInFlight || pendingStatePayloads.size === 0) return;
  const [target, payload] = pendingStatePayloads.entries().next().value;
  pendingStatePayloads.delete(target);
  stateRequestInFlight = true;
  postJson("/api/state", payload).finally(() => {
    stateRequestInFlight = false;
    flushStateQueue();
  });
}

function sendTargetState(target, force = false) {
  if (!CONTROL_TARGETS.includes(target)) return;
  const payload = statePayload(target);
  const encoded = JSON.stringify(payload);
  if (!force && encoded === lastSentStateByTarget[target]) return;
  lastSentStateByTarget[target] = encoded;
  pendingStatePayloads.set(target, payload);
  flushStateQueue();
}

function sendState(force = false) {
  sendTargetState(activeTarget, force);
}

function sendAllTargetStates() {
  CONTROL_TARGETS.forEach((target) => {
    if (target === activeTarget || activeLinks[target]?.active) {
      sendTargetState(target, true);
    }
  });
}

function setupControls() {
  CONTROL_TARGETS.forEach((target) => {
    const input = els[`target${TARGET_LABELS[target]}`];
    input.addEventListener("change", () => {
      if (input.checked) selectControlTarget(target);
    });
  });

  els.authBtn.addEventListener("click", () => sendCommand("auth"));
  els.armBtn.addEventListener("click", () => sendCommand("arm"));
  els.disarmBtn.addEventListener("click", () => sendCommand("disarm"));

  document.querySelectorAll(".attack-grid button").forEach((button) => {
    button.addEventListener("click", () => {
      const command = button.getAttribute("data-command");
      if (command) {
        sendCommand(command);
      }
    });
  });
  updateAttackControls();

  ["throttle", "roll", "pitch", "yaw", "altitude"].forEach((id) => {
    els[id].addEventListener("input", syncStateFromControls);
  });

  els.visionToggle.addEventListener("change", () => {
    state.visionEnabled = els.visionToggle.checked;
    refreshAttitudeCommand(activeTarget);
    renderCommand();
    sendState(true);
  });
  els.altitudeHoldToggle.addEventListener("change", () => {
    state.altitudeHold = els.altitudeHoldToggle.checked ? 1 : 0;
    renderCommand();
    sendState(true);
  });
}

function selectControlTarget(target, publish = true) {
  if (!CONTROL_TARGETS.includes(target) || target === activeTarget) return;
  if (publish) {
    selectionVersion += 1;
    // Discard unsent payloads created under the previous selection. An older
    // in-flight response is ignored by applyCommandSnapshot below.
    pendingStatePayloads.clear();
  }
  activeTarget = target;
  state = targetStates[target];
  rawAxes = targetRawAxes[target];
  visionCorrection = targetVisionCorrections[target];

  CONTROL_TARGETS.forEach((name) => {
    const input = els[`target${TARGET_LABELS[name]}`];
    const box = els[`target${TARGET_LABELS[name]}Box`];
    input.checked = name === activeTarget;
    box.classList.toggle("selected", name === activeTarget);
  });

  syncControlsFromState();
  renderCommand();
  updateAttackControls();
  drawTelemetryChart();
  if (publish) sendState(true);
}

function setupTabs() {
  if (!els.navFlightBtn || !els.flightPage) return;

  els.navFlightBtn.addEventListener("click", () => {
    els.navFlightBtn.classList.add("active");
    els.flightPage.style.display = "block";
  });
}

function syncStateFromControls() {
  rawAxes.rollDeg10 = Number(els.roll.value);
  rawAxes.pitchDeg10 = Number(els.pitch.value);
  rawAxes.yawDeg10 = Number(els.yaw.value);
  state.throttle = Number(els.throttle.value);
  state.altitudeCm = Number(els.altitude.value);
  refreshAttitudeCommand();
  state.altitudeHold = els.altitudeHoldToggle.checked ? 1 : 0;
  state.visionEnabled = els.visionToggle.checked;
  renderCommand();
  sendState();
}

function syncControlsFromState() {
  els.throttle.value = state.throttle;
  els.roll.value = Math.round(rawAxes.rollDeg10);
  els.pitch.value = Math.round(rawAxes.pitchDeg10);
  els.yaw.value = Math.round(rawAxes.yawDeg10);
  els.altitude.value = state.altitudeCm;
  els.altitudeHoldToggle.checked = Boolean(state.altitudeHold);
  els.visionToggle.checked = state.visionEnabled;
}

function renderCommand() {
  const securityOnly = activeTarget === "malicious";
  els.commandPanel.classList.toggle("security-only", securityOnly);
  els.commandPanelTitle.textContent = securityOnly ? "Security Endpoint" : "Flight Command";
  if (securityOnly) {
    els.commandSummary.textContent = "Malicious security endpoint | attack controls only";
    return;
  }
  els.throttleValue.textContent = `${Math.round(state.throttle / 10)}%`;
  els.rollValue.textContent = formatDeg10(state.rollDeg10);
  els.pitchValue.textContent = formatDeg10(state.pitchDeg10);
  els.yawValue.textContent = formatDeg10(state.yawDeg10);
  els.altitudeValue.textContent = `${state.altitudeCm} cm`;
  els.commandSummary.textContent =
    `${displayTargetLabel(activeTarget)} | throttle ${Math.round(state.throttle / 10)}% | roll ${(state.rollDeg10 / 10).toFixed(1)} | ` +
    `pitch ${(state.pitchDeg10 / 10).toFixed(1)} | yaw ${(state.yawDeg10 / 10).toFixed(1)} | ` +
    `alt ${state.altitudeCm} ${state.altitudeHold ? "z hold" : "z manual"} | ` +
     `${state.armed ? "armed" : "disarmed"}`;
}

function applyCommandSnapshot(command) {
  if (!command) return;
  const incomingSelectionVersion = Number(command.selectionVersion || 0);
  if (commandStateHydrated && incomingSelectionVersion < selectionVersion) {
    return;
  }
  const snapshots = command.targets || {
    [command.controlTarget || activeTarget]: command,
  };
  CONTROL_TARGETS.forEach((target) => {
    const incoming = snapshots[target];
    if (!incoming) return;
    Object.assign(targetStates[target], incoming, { controlTarget: target });
    if (!targetStates[target].visionEnabled) {
      Object.assign(targetRawAxes[target], {
        rollDeg10: targetStates[target].rollDeg10,
        pitchDeg10: targetStates[target].pitchDeg10,
        yawDeg10: targetStates[target].yawDeg10,
      });
    }
  });

  const requestedTarget = command.activeTarget || command.controlTarget;
  const authoritativeSelection = !commandStateHydrated ||
    incomingSelectionVersion > selectionVersion;
  if (authoritativeSelection && CONTROL_TARGETS.includes(requestedTarget)) {
    selectionVersion = Math.max(selectionVersion, incomingSelectionVersion);
    if (requestedTarget !== activeTarget) {
      selectControlTarget(requestedTarget, false);
    }
  }
  commandStateHydrated = true;
  state = targetStates[activeTarget];
  rawAxes = targetRawAxes[activeTarget];
  visionCorrection = targetVisionCorrections[activeTarget];
  syncControlsFromState();
  renderCommand();
}

function renderStatus(snapshot) {
  const serial = snapshot.serial || {};
  const connected = Boolean(serial.connected);
  els.serialPill.textContent = connected ? `Connected ${serial.port}` : serial.status || "Searching";
  els.serialPill.className = connected ? "pill ok" : serial.lastError ? "pill bad" : "pill warn";
  renderPorts(serial.ports || [], serial.port || serial.preferredPort || "");

  const dashboard = snapshot.dashboard || {};
  els.attackMetric.textContent = String(dashboard.attackCount || 0);
  els.telemetryMetric.textContent = String(dashboard.telemetryCount || 0);
  renderPacketSizes(dashboard.packetSizes || {});
  renderProtocol(dashboard.protocol || {});
  els.kGlLatencyMetric.textContent = formatLiveLatency(dashboard.kGlLatencyMs);
  els.kLfLatencyMetric.textContent = electedLeaderActive
    ? "Unavailable"
    : formatLiveLatency(dashboard.kLfLatencyMs);
  renderLinks(dashboard.links || {});
  applyCommandSnapshot(snapshot.command);

  Object.entries(dashboard.telemetry || {}).forEach(([source, message]) => {
    renderTelemetry(source, message);
  });

  if (dashboard.events) {
    const localEvents = eventHistory.filter((event) => event.local === true);
    const incoming = [...dashboard.events, ...localEvents].sort((a, b) => b.ts - a.ts);
    const changed = incoming.length !== eventHistory.length ||
      incoming[0]?.ts !== eventHistory[0]?.ts ||
      incoming[0]?.text !== eventHistory[0]?.text;
    if (changed) {
      eventHistory = incoming;
      renderEvents(eventHistory);
    }
  }
}

function renderProtocol(protocol) {
  const targetChannel = protocol.targetChannel ?? "n/a";
  const actualChannel = protocol.actualChannel ?? protocol.channel ?? "waiting";
  const channelText =
    actualChannel === "waiting" ? "waiting" : `${actualChannel} (target ${targetChannel})`;
  const activeLeader = protocol.activeLeader || protocol.configuredLeader || "waiting";
  const nextElectedLeaderActive = Boolean(protocol.backupLeaderActive);
  if (nextElectedLeaderActive !== electedLeaderActive) {
    electedLeaderActive = nextElectedLeaderActive;
    applyLeadershipPresentation();
  }

  els.protocolName.textContent = protocol.name || "SwarmAuth";
  els.protocolTransport.textContent = protocol.transport || "ESP-NOW";
  els.wifiChannel.textContent = channelText;
  els.groundLinkState.textContent = protocol.groundLink || "waiting";
  els.swarmLinkState.textContent = protocol.swarmLink || "waiting";
  els.attitudePidState.textContent = protocol.attitudePid || "Always On";
  els.groundSessionValue.textContent = protocol.groundSession || "waiting";
  els.leaderElectionState.textContent = protocol.leaderElection || "Primary leader";
  els.commandRate.textContent = `${protocol.commandRateHz || 33} Hz`;
  els.telemetryRate.textContent = `${protocol.telemetryRateHz || 10} Hz`;
  els.flightLoopRate.textContent = `${protocol.flightLoopHz || 250} Hz`;
  els.groundMacValue.textContent = protocol.groundMac || "waiting";
  els.leaderMacValue.textContent = activeLeader;
  els.serialNoiseValue.textContent = String(protocol.ignoredSerialLines || 0);

  els.protocolSummary.textContent =
    `${protocol.transport || "ESP-NOW"} channel ${channelText} | ` +
    `Ground-Link: ${protocol.groundLink || "waiting"} | ` +
    `Swarm-Link: ${protocol.swarmLink || "waiting"}`;
}

function renderLinks(links) {
  activeLinks = links;
  renderOneLink("leader", links.leader);
  renderOneLink("follower", links.follower);
  renderOneLink("malicious", links.malicious);
  if (electedLeaderActive && activeTarget === "follower") {
    selectControlTarget("leader");
  }
  CONTROL_TARGETS.forEach((target) => {
    const active = Boolean(links[target]?.active);
    const input = els[`target${TARGET_LABELS[target]}`];
    const box = els[`target${TARGET_LABELS[target]}Box`];
    input.disabled = !active;
    box.classList.toggle("unavailable", !active);
    box.classList.toggle("selected", target === activeTarget);
    if (!active) {
      const correction = targetVisionCorrections[target];
      correction.rollDeg10 = 0;
      correction.pitchDeg10 = 0;
      correction.valid = false;
      refreshAttitudeCommand(target);
    }
  });
  updateAttackControls();
  renderVisionIdentities();
}

function renderOneLink(role, link) {
  const card = els[`${role}LinkCard`];
  const metric = els[`${role}LinkMetric`];
  const age = els[`${role}LinkAge`];
  if (!card || !metric || !age) return;

  const active = Boolean(link?.active);
  const ageMs = typeof link?.ageMs === "number" && Number.isFinite(link.ageMs)
    ? link.ageMs
    : NaN;
  const gapMs = typeof link?.gapMs === "number" && Number.isFinite(link.gapMs)
    ? link.gapMs
    : NaN;
  const hasSeen = Number.isFinite(ageMs);
  const hasGap = Number.isFinite(gapMs);
  const stale = hasSeen && ageMs > LINK_ACTIVE_MS;
  card.classList.remove("link-ok", "link-warn", "link-bad");
  card.classList.add(active ? "link-ok" : stale ? "link-bad" : "link-warn");
  metric.textContent = active ? "Active" : stale ? "Lost" : "Waiting";

  const detail = link?.detail || (active ? "valid packets" : "no packets");
  const gapNote = hasGap && gapMs >= 1000
    ? ` | last gap ${formatLinkDuration(gapMs)}`
    : "";
  age.textContent = hasSeen
    ? `${detail}${gapNote} | updated ${formatLinkAge(ageMs)}`
    : detail;
}

function formatLinkAge(ageMs) {
  return `${formatLinkDuration(ageMs)} ago`;
}

function formatLinkDuration(ageMs) {
  // Keep the millisecond counter visible, but quantize it so rapid packet
  // arrivals cannot make the label flicker dozens of times per second.
  const safeMs = Math.max(0, Number(ageMs) || 0);
  const stepMs = safeMs < 10000 ? 250 : 1000;
  const roundedMs = Math.round(safeMs / stepMs) * stepMs;
  return `~${roundedMs.toLocaleString("en-US")} ms`;
}

function formatLiveLatency(durationMs) {
  if (!Number.isFinite(durationMs) || durationMs < 0) return "n/a";
  return `${Math.round(durationMs).toLocaleString("en-US")} ms`;
}

function renderPorts(ports, selected) {
  const current = els.portSelect.value;
  els.portSelect.innerHTML = "";
  const auto = document.createElement("option");
  auto.value = "";
  auto.textContent = "Auto-detect";
  els.portSelect.append(auto);
  ports.forEach((port) => {
    const option = document.createElement("option");
    option.value = port.device;
    option.textContent = `${port.device} ${port.description || ""}`.trim();
    els.portSelect.append(option);
  });
  els.portSelect.value = selected || current || "";
}

function renderPacketSizes(sizes) {
  const entries = Object.entries(sizes).filter(([, value]) => Number.isFinite(value));
  if (!entries.length) {
    els.packetSizes.textContent = "Packet sizes waiting";
    return;
  }
  els.packetSizes.textContent = entries.map(([key, value]) => `${key}=${value}B`).join(" | ");
}

function renderTelemetry(source, message) {
  if (electedLeaderActive && source === "leader") return;
  if (!electedLeaderActive && source === "follower" && message.promoted_leader === true) return;
  const promotedLeader = electedLeaderActive &&
    source === "follower" && message.promoted_leader === true;
  const prefix = promotedLeader
    ? "leader"
    : CONTROL_TARGETS.includes(source) ? source : "leader";
  const auth =
    message.follower_authenticated ?? message.auth ?? message.authenticated ?? "n/a";
  if (source === "malicious") {
    els.maliciousAuth.textContent = String(auth);
    els.maliciousReject.textContent = message.last_reject || "n/a";
    els.maliciousMpu.textContent = boolText(message.mpu_ok);
    els.maliciousRoll.textContent = message.roll_deg == null
      ? "n/a"
      : `${message.roll_deg} deg`;
    els.maliciousPitch.textContent = message.pitch_deg == null
      ? "n/a"
      : `${message.pitch_deg} deg`;
    els.maliciousRange.textContent = message.range_cm == null
      ? "n/a"
      : `${message.range_cm} cm`;
    els.maliciousTof.textContent = tofText(message);
    return;
  }
  els[`${prefix}Auth`].textContent = String(auth);
  els[`${prefix}Alt`].textContent =
    message.alt_cm == null ? "n/a" : `${message.alt_cm} cm`;
  els[`${prefix}Roll`].textContent =
    message.roll_deg == null ? "n/a" : `${message.roll_deg} deg`;
  els[`${prefix}Pitch`].textContent =
    message.pitch_deg == null ? "n/a" : `${message.pitch_deg} deg`;
  els[`${prefix}Reject`].textContent = message.last_reject || "n/a";
  els[`${prefix}Mpu`].textContent = boolText(message.mpu_ok);
  els[`${prefix}Tof`].textContent = tofText(message);
  els[`${prefix}Pwm`].textContent = boolText(message.motor_output_enabled);
  renderMotors(els[`${prefix}Motors`], message.motors || []);

  if (source === "leader" && !electedLeaderActive) {
    els.authMetric.textContent = auth === true ? "Authenticated" : "Waiting";
    els.kGlLatencyMetric.textContent = formatLiveLatency(message.k_gl_latency_ms);
    els.kLfLatencyMetric.textContent = auth === true
      ? formatLiveLatency(message.k_lf_latency_ms)
      : "n/a";
  } else if (promotedLeader) {
    els.authMetric.textContent = "Not connected";
    els.kGlLatencyMetric.textContent = formatLiveLatency(message.k_gl_latency_ms);
    els.kLfLatencyMetric.textContent = "Unavailable";
  }

  const chartKey = promotedLeader ? "leader" : (source === "follower" ? "follower" : "leader");
  const history = telemetryHistory[chartKey];
  if (history) {
    history.push({
      roll: Number(message.roll_deg ?? 0),
      pitch: Number(message.pitch_deg ?? 0),
      alt: Number(message.alt_cm ?? 0),
    });
    if (history.length > CHART_MAX_POINTS) {
      history.shift();
    }
    const viewedKey = activeTarget === "follower" && !electedLeaderActive ? "follower" : "leader";
    if (chartKey === viewedKey) {
      drawTelemetryChart();
    }
  }
}

function drawTelemetryChart() {
  const canvas = els.telemetryChart;
  if (!canvas || typeof canvas.getContext !== "function") return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const viewedKey = activeTarget === "follower" && !electedLeaderActive ? "follower" : "leader";
  if (els.chartSubtitle) {
    els.chartSubtitle.textContent =
      `10-second rolling attitude & altitude waveform (${displayTargetLabel(viewedKey)})`;
  }
  const samples = telemetryHistory[viewedKey] || [];
  const w = canvas.width;
  const h = canvas.height;
  const padL = 46;
  const padR = 46;
  const padT = 16;
  const padB = 22;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  ctx.clearRect(0, 0, w, h);
  ctx.fillStyle = "#070b12";
  ctx.fillRect(0, 0, w, h);

  // Grid lines & zero-attitude center line
  ctx.strokeStyle = "rgba(148, 163, 184, 0.12)";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i += 1) {
    const y = padT + (plotH * i) / 4;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
  }
  ctx.strokeStyle = "rgba(148, 163, 184, 0.24)";
  ctx.setLineDash([4, 4]);
  const midY = padT + plotH / 2;
  ctx.beginPath();
  ctx.moveTo(padL, midY);
  ctx.lineTo(w - padR, midY);
  ctx.stroke();
  ctx.setLineDash([]);

  ctx.fillStyle = "#94a3b8";
  ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
  ctx.textAlign = "right";
  ctx.fillText("+25°", padL - 8, padT + 9);
  ctx.fillText("0°", padL - 8, midY + 4);
  ctx.fillText("-25°", padL - 8, padT + plotH);

  ctx.textAlign = "left";
  ctx.fillStyle = "#fbbf24";
  ctx.fillText("150cm", w - padR + 8, padT + 9);
  ctx.fillText("75cm", w - padR + 8, midY + 4);
  ctx.fillText("0cm", w - padR + 8, padT + plotH);

  if (samples.length < 2) {
    ctx.fillStyle = "#64748b";
    ctx.textAlign = "center";
    ctx.font = "12px system-ui, sans-serif";
    ctx.fillText("Waiting for 10 Hz telemetry samples...", w / 2, midY + 4);
    return;
  }

  const plotSeries = (getter, color, minV, maxV) => {
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    samples.forEach((sample, idx) => {
      const x = padL + (idx / (CHART_MAX_POINTS - 1)) * plotW;
      const ratio = clamp((getter(sample) - minV) / (maxV - minV), 0, 1);
      const y = padT + (1 - ratio) * plotH;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
  };

  plotSeries((s) => s.alt, "#fbbf24", 0, 150);
  plotSeries((s) => s.roll, "#38bdf8", -25, 25);
  plotSeries((s) => s.pitch, "#34d399", -25, 25);
}

function displayTargetLabel(target) {
  if (target === "leader" && electedLeaderActive) return "Elected Leader";
  return TARGET_LABELS[target] || target;
}

function clearTelemetryCard(prefix, placeholder = "n/a") {
  ["Auth", "Alt", "Roll", "Pitch", "Reject", "Mpu", "Tof", "Pwm"].forEach((suffix) => {
    const element = els[`${prefix}${suffix}`];
    if (element) element.textContent = placeholder;
  });
  const motors = els[`${prefix}Motors`];
  if (motors) renderMotors(motors, []);
}

function applyLeadershipPresentation() {
  els.leaderLinkLabel.textContent = electedLeaderActive ? "Elected Leader link" : "Leader link";
  els.followerLinkLabel.textContent = "Follower link";
  els.targetLeaderTitle.textContent = electedLeaderActive ? "1 Elected Leader" : "1 Leader";
  els.targetLeaderRoute.textContent = electedLeaderActive
    ? "Ground direct (promoted board)"
    : "Ground direct";
  els.targetFollowerTitle.textContent = "2 Follower";
  els.targetFollowerRoute.textContent = electedLeaderActive
    ? "Unavailable while elected"
    : "via Leader";
  els.leaderCardTitle.textContent = electedLeaderActive ? "Elected Leader" : "Leader";
  els.followerCardTitle.textContent = electedLeaderActive ? "Follower (unavailable)" : "Follower";
  els.authMetricLabel.textContent = electedLeaderActive ? "Downstream follower" : "Follower auth";
  if (electedLeaderActive) {
    els.authMetric.textContent = "Not connected";
    clearTelemetryCard("follower", "Unavailable");
  } else {
    clearTelemetryCard("follower", "Waiting");
  }
  renderCommand();
}

function boolText(value) {
  if (value === true) return "OK";
  if (value === false) return "NO";
  return "n/a";
}

function tofText(message) {
  const status = Number(message.tof_status);
  if (status === 252) return TOF_STATUS_LABELS.get(status);
  if (message.tof_ok === true) return "Range OK";
  if (message.tof_ok === false && status === 0) return "No valid range";
  if (Number.isInteger(status) && TOF_STATUS_LABELS.has(status)) {
    return TOF_STATUS_LABELS.get(status);
  }
  if (message.tof_ok === false) return "No valid range";
  return "n/a";
}

function renderMotors(container, motors) {
  if (!container) return;
  if (!container._motorNodes || container._motorNodes.length !== 4) {
    container.innerHTML = "";
    const fragment = document.createDocumentFragment();
    container._motorNodes = [];
    for (let index = 0; index < 4; index += 1) {
      const item = document.createElement("div");
      item.className = "motor";
      const label = document.createElement("span");
      const bar = document.createElement("div");
      bar.className = "bar";
      const fill = document.createElement("i");
      bar.append(fill);
      item.append(label, bar);
      fragment.append(item);
      container._motorNodes.push({ label, fill });
    }
    container.append(fragment);
  }
  for (let index = 0; index < 4; index += 1) {
    const value = Number(motors[index] || 0);
    const percent = Math.round(clamp((value / MOTOR_PWM_LIMIT) * 100, 0, 100));
    const node = container._motorNodes[index];
    node.label.textContent = `${MOTOR_LABELS[index]} ${percent}% (PWM ${value})`;
    node.fill.style.width = `${percent}%`;
  }
}

function createEventItem(event) {
  const item = document.createElement("li");
  const time = document.createElement("time");
  time.textContent = new Date(event.ts).toLocaleTimeString();
  const kind = document.createElement("span");
  const category = String(event.category || "system");
  kind.className = "event-kind";
  kind.dataset.kind = category.toLowerCase();
  kind.textContent = category;
  const text = document.createElement("span");
  text.className = event.level || "info";
  text.textContent = event.text;
  item.append(time, kind, text);
  return item;
}

function renderEvents(events) {
  if (!els.eventList) return;
  const visible = events.slice(0, MAX_VISIBLE_EVENTS);
  els.eventList.innerHTML = "";
  const fragment = document.createDocumentFragment();
  visible.forEach((event) => fragment.append(createEventItem(event)));
  els.eventList.append(fragment);
}

function prependEvent(event) {
  eventHistory.unshift(event);
  if (eventHistory.length > MAX_VISIBLE_EVENTS) {
    eventHistory.length = MAX_VISIBLE_EVENTS;
  }
  if (!els.eventList) return;
  els.eventList.prepend(createEventItem(event));
  while (els.eventList.children.length > MAX_VISIBLE_EVENTS && els.eventList.lastElementChild) {
    els.eventList.lastElementChild.remove();
  }
}

function pushLocalEvent(text, level = "info") {
  prependEvent({ ts: Date.now(), text, level, category: "local", local: true });
}

function setupEvents() {
  const source = new EventSource("/events");
  source.onmessage = (event) => {
    const payload = JSON.parse(event.data);
    if (payload.type === "snapshot") {
      renderStatus(payload.snapshot);
    } else if (payload.type === "event") {
      prependEvent(payload.event);
    } else if (payload.type === "telemetry") {
      renderTelemetry(payload.source, payload.message);
    } else if (payload.type === "links") {
      renderLinks(payload.links || {});
    } else if (payload.type === "protocol") {
      renderProtocol(payload.protocol || {});
    } else if (payload.type === "eventsCleared") {
      eventHistory = eventHistory.filter((event) => event.local === true);
      renderEvents(eventHistory);
    } else if (payload.type === "status") {
      fetchStatus();
    } else if (payload.type === "commandState") {
      applyCommandSnapshot(payload);
    }
  };

  els.autoConnectBtn.addEventListener("click", () => {
    postJson("/api/connect", { port: els.portSelect.value || null });
  });
  els.disconnectBtn.addEventListener("click", () => postJson("/api/disconnect", {}));
  els.portSelect.addEventListener("change", () => {
    postJson("/api/connect", { port: els.portSelect.value || null });
  });
  els.cameraToggleBtn.addEventListener("click", () => setCameraViewOpen(!cameraViewOpen));
  els.cameraCalibrateBtn.addEventListener("click", () => {
    if (!stream) {
      setCameraViewOpen(true);
      setVisionStatus("Start sensor first", true);
      return;
    }
    startVisionCalibration();
  });
  els.cameraBtn.addEventListener("click", toggleCamera);
  setCameraViewOpen(false);
}

function setupKeyboard() {
  window.addEventListener("keydown", (event) => {
    if (event.target && ["INPUT", "SELECT", "BUTTON"].includes(event.target.tagName)) {
      return;
    }
    const key = event.key.toLowerCase();
    if (key === "f") sendCommand("autoflight");
    if (key === "a") sendCommand("auth");
    if (key === "m") sendCommand("arm");
    if (key === " ") sendCommand("disarm");
    if (key === "r") sendCommand("replay");
    if (key === "x") sendCommand("attack badtag");
    if (key === "y") sendCommand("attack fakeauth");
    if (key === "b") sendCommand("attack burst");
    if (key === "n") sendCommand("attack stop");
  });
}

function pollGamepad(timestamp) {
  if (timestamp - lastGamepadPoll < GAMEPAD_POLL_MS) {
    requestAnimationFrame(pollGamepad);
    return;
  }
  const dt = lastGamepadPoll ? clamp((timestamp - lastGamepadPoll) / 1000, 0.001, 0.05) : 0.016;
  lastGamepadPoll = timestamp;
  const pads = navigator.getGamepads ? navigator.getGamepads() : [];
  const pad = Array.from(pads).find(Boolean);
  if (!pad) {
    els.gamepadName.textContent = "Not detected";
    requestAnimationFrame(pollGamepad);
    return;
  }

  els.gamepadName.textContent = pad.id;
  els.gamepadState.textContent =
    `left Y throttle | left X yaw | right X roll | right Y pitch | D-pad up/down altitude | ` +
    `axes ${pad.axes.map((axis) => axis.toFixed(2)).join(", ")} | buttons ${pad.buttons.length}`;

  buttonMap.forEach(([label, command, description], index) => {
    const pressed = Boolean(pad.buttons[index]?.pressed);
    const wasPressed = Boolean(previousButtons[index]);
    if (pressed && !wasPressed) {
      if (sendCommand(command)) {
        pushLocalEvent(`button ${label}: ${description}`);
      }
    }
    previousButtons[index] = pressed;
  });

  if (activeTarget === "malicious") {
    els.gamepadState.textContent = "B replay | X bad HMAC | Y fake auth | LB burst | RB stop";
    requestAnimationFrame(pollGamepad);
    return;
  }

  const [leftX, leftY] = isolateStick(pad.axes[0] || 0, pad.axes[1] || 0);
  const [rightX, rightY] = isolateStick(pad.axes[2] || 0, pad.axes[3] || 0);

  const targetYaw = axisToDeg10(leftX, GAMEPAD_YAW_MAX_DEG10);
  const targetRoll = axisToDeg10(rightX, GAMEPAD_ROLL_MAX_DEG10);
  const targetPitch = axisToDeg10(-rightY, GAMEPAD_PITCH_MAX_DEG10);

  rawAxes.rollDeg10 = slewToward(rawAxes.rollDeg10, targetRoll, GAMEPAD_ROLL_SLEW_DEG10_PER_SEC * dt);
  rawAxes.pitchDeg10 = slewToward(rawAxes.pitchDeg10, targetPitch, GAMEPAD_PITCH_SLEW_DEG10_PER_SEC * dt);
  rawAxes.yawDeg10 = slewToward(rawAxes.yawDeg10, targetYaw, GAMEPAD_YAW_SLEW_DEG10_PER_SEC * dt);

  const throttleAxis = shapeAxis(-leftY);
  if (throttleAxis !== 0) {
    const throttleRate = throttleAxis > 0 ? GAMEPAD_THROTTLE_UP_PER_SEC : GAMEPAD_THROTTLE_DOWN_PER_SEC;
    state.throttle = Math.round(clamp(state.throttle + throttleAxis * throttleRate * dt, 0, 1000));
  }

  const altitudeDirection = dpadAltitudeDirection(pad);
  if (altitudeDirection !== 0) {
    state.altitudeCm = Math.round(clamp(
      state.altitudeCm + altitudeDirection * GAMEPAD_ALTITUDE_RATE_CM_PER_SEC * dt,
      10,
      200,
    ));
  }

  refreshAttitudeCommand();

  syncControlsFromState();
  renderCommand();
  requestAnimationFrame(pollGamepad);
}

function deadzone(value, threshold = 0.15) {
  return shapeAxis(value, threshold, 0);
}

function setVisionStatus(text, force = false) {
  if (!els.visionStatus) return;
  const now = performance.now();
  if (force || now - visionTracker.lastStatusMs > 120) {
    els.visionStatus.textContent = text;
    visionTracker.lastStatusMs = now;
  }
}

function resetVisionTracking() {
  visionTracker.registrationIndex = 0;
  visionTracker.candidateX = 0;
  visionTracker.candidateY = 0;
  visionTracker.candidateSize = 0;
  visionTracker.candidateTarget = null;
  visionTracker.candidateFrames = 0;
  visionTracker.lastStatusMs = 0;
  visionTracker.lastFrameMs = 0;
  FLIGHT_TARGETS.forEach((target) => {
    Object.assign(visionTracker.tracks[target], {
      registered: false,
      centerX: 0,
      centerY: 0,
      targetX: 0,
      targetY: 0,
      velocityX: 0,
      velocityY: 0,
      markerSize: 0,
      confidence: 0,
      matchedFrames: 0,
      offlineSince: 0,
      lastSeen: 0,
    });
    Object.assign(targetVisionCorrections[target], {
      rollDeg10: 0,
      pitchDeg10: 0,
      lastSeen: 0,
      valid: false,
    });
    refreshAttitudeCommand(target);
  });
  renderVisionIdentities();
}

function startVisionCalibration() {
  resetVisionTracking();
  const next = nextVisionRegistrationTarget();
  setVisionStatus(
    next ? `Show ${TARGET_LABELS[next]} marker` : "Waiting for a connected drone",
    true,
  );
}

function applyVisionDeadband(error) {
  const magnitude = Math.abs(error);
  if (magnitude <= VISION_ERROR_DEADBAND) return 0;
  return Math.sign(error) * ((magnitude - VISION_ERROR_DEADBAND) / (1 - VISION_ERROR_DEADBAND));
}

function smoothNumber(current, target, alpha) {
  return current + (target - current) * alpha;
}

function isVisionTargetAvailable(target) {
  return Boolean(activeLinks[target]?.active);
}

function availableVisionTargets() {
  return FLIGHT_TARGETS.filter(isVisionTargetAvailable);
}

function nextVisionRegistrationTarget() {
  return FLIGHT_TARGETS.find(
    (target) => isVisionTargetAvailable(target) && !visionTracker.tracks[target].registered,
  ) || null;
}

function renderVisionIdentities() {
  FLIGHT_TARGETS.forEach((target) => {
    const element = els[`vision${TARGET_LABELS[target]}Identity`];
    if (!element) return;
    const registered = visionTracker.tracks[target].registered;
    const available = isVisionTargetAvailable(target);
    element.textContent = `${TARGET_LABELS[target]} ${
      !available ? "offline" : registered ? "tracked" : "waiting"
    }`;
    element.classList.toggle("locked", available && registered);
  });
}

function findVisualMarkers(ctx, canvas) {
  const frame = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const data = frame.data;
  const step = VISION_SCAN_STEP;
  const cols = Math.floor(canvas.width / step);
  const rows = Math.floor(canvas.height / step);
  const mask = new Uint8Array(cols * rows);

  for (let gy = 0; gy < rows; gy += 1) {
    const y = gy * step;
    for (let gx = 0; gx < cols; gx += 1) {
      const x = gx * step;
      const i = (y * canvas.width + x) * 4;
      const r = data[i];
      const g = data[i + 1];
      const b = data[i + 2];
      const maxOther = Math.max(r, b);
      const chroma = g - maxOther;
      const ratio = g / Math.max(1, maxOther);
      const brightness = r + g + b;

      if (g >= 58 && brightness >= 90 && chroma >= 22 && ratio >= 1.16) {
        mask[gy * cols + gx] = 1;
      }
    }
  }

  const queue = new Int32Array(mask.length);
  const markers = [];
  for (let start = 0; start < mask.length; start += 1) {
    if (mask[start] === 0) continue;
    let head = 0;
    let tail = 0;
    queue[tail++] = start;
    mask[start] = 0;
    let count = 0;
    let sumX = 0;
    let sumY = 0;
    let minX = cols;
    let minY = rows;
    let maxX = 0;
    let maxY = 0;

    while (head < tail) {
      const index = queue[head++];
      const gx = index % cols;
      const gy = Math.floor(index / cols);
      count += 1;
      sumX += gx * step;
      sumY += gy * step;
      minX = Math.min(minX, gx);
      minY = Math.min(minY, gy);
      maxX = Math.max(maxX, gx);
      maxY = Math.max(maxY, gy);

      for (let dy = -1; dy <= 1; dy += 1) {
        for (let dx = -1; dx <= 1; dx += 1) {
          if (dx === 0 && dy === 0) continue;
          const nx = gx + dx;
          const ny = gy + dy;
          if (nx < 0 || nx >= cols || ny < 0 || ny >= rows) continue;
          const next = ny * cols + nx;
          if (mask[next] === 1) {
            mask[next] = 0;
            queue[tail++] = next;
          }
        }
      }
    }

    const widthCells = maxX - minX + 1;
    const heightCells = maxY - minY + 1;
    const aspect = Math.max(widthCells / heightCells, heightCells / widthCells);
    const fill = count / (widthCells * heightCells);
    if (count >= 8 && aspect <= 3.2 && fill >= 0.2) {
      markers.push({
        x: sumX / count,
        y: sumY / count,
        count,
        width: widthCells * step,
        height: heightCells * step,
      });
    }
  }
  return markers.sort((a, b) => b.count - a.count).slice(0, 8);
}

function assignVisionMarkers(markers, now) {
  const targets = FLIGHT_TARGETS.filter(
    (target) => isVisionTargetAvailable(target) && visionTracker.tracks[target].registered,
  );
  let bestCost = Infinity;
  let best = new Map();

  function search(targetIndex, used, cost, assignments) {
    if (cost >= bestCost) return;
    if (targetIndex >= targets.length) {
      bestCost = cost;
      best = new Map(assignments);
      return;
    }

    const target = targets[targetIndex];
    const track = visionTracker.tracks[target];
    const ageSeconds = Math.min(0.15, Math.max(0, now - track.lastSeen) / 1000);
    const predictedX = track.centerX + track.velocityX * ageSeconds;
    const predictedY = track.centerY + track.velocityY * ageSeconds;
    const motionAllowance = Math.min(55, Math.hypot(track.velocityX, track.velocityY) * 0.08);
    const gate = VISION_TRACK_GATE_PX + motionAllowance;

    search(targetIndex + 1, used, cost + gate * 1.08, assignments);
    markers.forEach((marker, markerIndex) => {
      if (used.has(markerIndex)) return;
      const distance = Math.hypot(marker.x - predictedX, marker.y - predictedY);
      if (distance > gate) return;
      const sizePenalty = track.markerSize > 0
        ? Math.abs(Math.log(marker.count / track.markerSize)) * 28
        : 0;
      if (distance + sizePenalty > gate * 1.08) return;

      used.add(markerIndex);
      assignments.set(target, markerIndex);
      search(targetIndex + 1, used, cost + distance + sizePenalty, assignments);
      assignments.delete(target);
      used.delete(markerIndex);
    });
  }

  search(0, new Set(), 0, new Map());
  return best;
}

function updateVisionTracks(markers, now, canvas) {
  const assignments = assignVisionMarkers(markers, now);
  const used = new Set(assignments.values());
  FLIGHT_TARGETS.forEach((target) => {
    const track = visionTracker.tracks[target];
    if (!track.registered) return;
    const markerIndex = assignments.get(target);
    if (markerIndex === undefined) return;

    const marker = markers[markerIndex];
    const dtSeconds = clamp((now - track.lastSeen) / 1000, 0.016, 0.15);
    const previousX = track.centerX;
    const previousY = track.centerY;
    track.centerX = smoothNumber(track.centerX, marker.x, VISION_CENTER_ALPHA);
    track.centerY = smoothNumber(track.centerY, marker.y, VISION_CENTER_ALPHA);
    const measuredVelocityX = (track.centerX - previousX) / dtSeconds;
    const measuredVelocityY = (track.centerY - previousY) / dtSeconds;
    track.velocityX = smoothNumber(track.velocityX, measuredVelocityX, VISION_VELOCITY_ALPHA);
    track.velocityY = smoothNumber(track.velocityY, measuredVelocityY, VISION_VELOCITY_ALPHA);
    track.markerSize = smoothNumber(track.markerSize || marker.count, marker.count, 0.25);
    track.confidence = Math.min(1, track.confidence + 0.16);
    track.matchedFrames += 1;
    track.lastSeen = now;

    const correction = targetVisionCorrections[target];
    let errX = applyVisionDeadband((track.centerX - track.targetX) / (canvas.width / 2));
    let errY = applyVisionDeadband((track.centerY - track.targetY) / (canvas.height / 2));
    if (els.visionInvertX?.checked) errX *= -1;
    if (els.visionInvertY?.checked) errY *= -1;
    const velocityX = track.velocityX / (canvas.width / 2);
    const velocityY = track.velocityY / (canvas.height / 2);
    const rollTarget = clamp(
      -errX * VISION_POSITION_GAIN_DEG10 - velocityX * VISION_VELOCITY_DAMP_DEG10,
      -VISION_CORRECTION_LIMIT_DEG10,
      VISION_CORRECTION_LIMIT_DEG10,
    );
    const pitchTarget = clamp(
      errY * VISION_POSITION_GAIN_DEG10 + velocityY * VISION_VELOCITY_DAMP_DEG10,
      -VISION_CORRECTION_LIMIT_DEG10,
      VISION_CORRECTION_LIMIT_DEG10,
    );
    const maxDelta = VISION_CORRECTION_SLEW_DEG10_PER_SEC * dtSeconds;
    correction.rollDeg10 = Math.round(slewToward(correction.rollDeg10, rollTarget, maxDelta));
    correction.pitchDeg10 = Math.round(slewToward(correction.pitchDeg10, pitchTarget, maxDelta));
    correction.lastSeen = now;
    correction.valid = track.matchedFrames >= 3 &&
      track.confidence >= VISION_TRACK_MIN_CONFIDENCE;
  });

  const registrationTarget = nextVisionRegistrationTarget();
  if (registrationTarget) {
    const target = registrationTarget;
    if (visionTracker.candidateTarget !== target) {
      visionTracker.candidateTarget = target;
      visionTracker.candidateFrames = 0;
      visionTracker.candidateSize = 0;
    }
    const remaining = markers
      .map((marker, index) => ({ marker, index }))
      .filter(({ marker, index }) => {
        if (used.has(index)) return false;
        return FLIGHT_TARGETS.every((registeredTarget) => {
          const registeredTrack = visionTracker.tracks[registeredTarget];
          if (!registeredTrack.registered) return true;
          return Math.hypot(
            marker.x - registeredTrack.centerX,
            marker.y - registeredTrack.centerY,
          ) > 30;
        });
      });
    let candidateIndex = -1;
    if (remaining.length > 0) {
      if (visionTracker.candidateFrames > 0) {
        remaining.sort((a, b) => (
          Math.hypot(a.marker.x - visionTracker.candidateX, a.marker.y - visionTracker.candidateY) -
          Math.hypot(b.marker.x - visionTracker.candidateX, b.marker.y - visionTracker.candidateY)
        ));
      } else {
        remaining.sort((a, b) => b.marker.count - a.marker.count);
      }
      candidateIndex = remaining[0].index;
    }
    if (candidateIndex >= 0) {
      const marker = markers[candidateIndex];
      const stable = visionTracker.candidateFrames > 0 &&
        Math.hypot(marker.x - visionTracker.candidateX, marker.y - visionTracker.candidateY) < 35 &&
        marker.count / Math.max(1, visionTracker.candidateSize) > 0.55 &&
        marker.count / Math.max(1, visionTracker.candidateSize) < 1.8;
      visionTracker.candidateFrames = stable ? visionTracker.candidateFrames + 1 : 1;
      visionTracker.candidateX = marker.x;
      visionTracker.candidateY = marker.y;
      visionTracker.candidateSize = marker.count;
      if (visionTracker.candidateFrames >= VISION_CALIBRATION_FRAMES) {
        Object.assign(visionTracker.tracks[target], {
          registered: true,
          centerX: marker.x,
          centerY: marker.y,
          targetX: marker.x,
          targetY: marker.y,
          velocityX: 0,
          velocityY: 0,
          markerSize: marker.count,
          confidence: 0.45,
          matchedFrames: 0,
          offlineSince: 0,
          lastSeen: now,
        });
        visionTracker.registrationIndex = FLIGHT_TARGETS.filter(
          (name) => visionTracker.tracks[name].registered,
        ).length;
        visionTracker.candidateFrames = 0;
        visionTracker.candidateSize = 0;
        visionTracker.candidateTarget = null;
        renderVisionIdentities();
      }
    } else {
      visionTracker.candidateFrames = 0;
    }
  }

  FLIGHT_TARGETS.forEach((target) => {
    const track = visionTracker.tracks[target];
    const correction = targetVisionCorrections[target];
    const ageMs = now - track.lastSeen;
    if (!isVisionTargetAvailable(target)) {
      if (track.offlineSince === 0) track.offlineSince = now;
      correction.rollDeg10 = 0;
      correction.pitchDeg10 = 0;
      correction.valid = false;
      refreshAttitudeCommand(target);
      return;
    }
    track.offlineSince = 0;
    if (track.registered && !assignments.has(target)) {
      track.confidence = Math.max(0, track.confidence - 0.12);
      if (ageMs > VISION_LOST_COAST_MS) {
        const maxDelta = VISION_CORRECTION_SLEW_DEG10_PER_SEC *
          (VISION_PROCESS_INTERVAL_MS / 1000);
        correction.rollDeg10 = Math.round(slewToward(correction.rollDeg10, 0, maxDelta));
        correction.pitchDeg10 = Math.round(slewToward(correction.pitchDeg10, 0, maxDelta));
        correction.valid = Math.abs(correction.rollDeg10) > 1 ||
          Math.abs(correction.pitchDeg10) > 1;
      }
    }
    if (track.registered && ageMs > VISION_LOST_RESET_MS) {
      track.matchedFrames = 0;
      track.confidence = 0;
      correction.rollDeg10 = 0;
      correction.pitchDeg10 = 0;
      correction.valid = false;
    }
    if (track.registered && ageMs > VISION_REACQUIRE_RESET_MS) {
      track.registered = false;
      track.markerSize = 0;
      track.velocityX = 0;
      track.velocityY = 0;
      renderVisionIdentities();
    }
    refreshAttitudeCommand(target);
    if (targetStates[target].visionEnabled) {
      sendTargetState(target);
    }
  });

  const availableTargets = availableVisionTargets();
  const next = nextVisionRegistrationTarget();
  const registeredAvailable = availableTargets.filter(
    (target) => visionTracker.tracks[target].registered,
  ).length;
  if (next) {
    setVisionStatus(
      `Registered ${registeredAvailable}/${availableTargets.length} available | show ${TARGET_LABELS[next]} marker`,
    );
  } else if (availableTargets.length === 0) {
    setVisionStatus("Waiting for a connected drone");
  } else {
    const locked = availableTargets.filter(
      (target) => targetVisionCorrections[target].valid,
    ).length;
    setVisionStatus(`Visual identities ${locked}/${availableTargets.length} available locked`);
  }
}

function drawVisionOverlay(ctx, canvas, markers, now) {
  markers.forEach((marker) => {
    ctx.strokeStyle = "rgba(217,157,54,0.5)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.arc(marker.x, marker.y, 11, 0, Math.PI * 2);
    ctx.stroke();
  });

  const colors = { leader: "#4fb477", follower: "#5e9ff2" };
  FLIGHT_TARGETS.forEach((target) => {
    const track = visionTracker.tracks[target];
    if (!track.registered || !isVisionTargetAvailable(target)) return;
    const color = colors[target];
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(track.targetX - 16, track.targetY);
    ctx.lineTo(track.targetX + 16, track.targetY);
    ctx.moveTo(track.targetX, track.targetY - 16);
    ctx.lineTo(track.targetX, track.targetY + 16);
    ctx.stroke();

    if (now - track.lastSeen <= 600) {
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.arc(track.centerX, track.centerY, 15, 0, Math.PI * 2);
      ctx.stroke();
      ctx.fillStyle = color;
      ctx.font = "14px system-ui";
      ctx.fillText(TARGET_LABELS[target], track.centerX + 20, track.centerY - 12);
    }
  });
}

function setCameraViewOpen(open) {
  cameraViewOpen = Boolean(open);
  els.cameraPanel.classList.toggle("expanded", cameraViewOpen);
  els.cameraPanel.classList.toggle("collapsed", !cameraViewOpen);
  els.cameraToggleBtn.textContent = cameraViewOpen ? "Hide" : "Show";
  els.cameraToggleBtn.setAttribute("aria-expanded", String(cameraViewOpen));
}

async function toggleCamera() {
  if (stream) {
    stopCamera(true);
    return;
  }
  setCameraViewOpen(true);
  resetVisionTracking();
  setVisionStatus("Opening visual feed", true);
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { width: { ideal: 640 }, height: { ideal: 360 } },
      audio: false,
    });
    els.cameraVideo.srcObject = stream;
    await els.cameraVideo.play();
    els.cameraBtn.textContent = "Stop Sensor";
    startVisionCalibration();
    cameraFrame = requestAnimationFrame(processCamera);
  } catch (error) {
    setVisionStatus(`Sensor blocked: ${error.message}`, true);
  }
}

function stopCamera(collapseView = false) {
  if (cameraFrame) {
    cancelAnimationFrame(cameraFrame);
    cameraFrame = null;
  }
  if (stream) {
    stream.getTracks().forEach((track) => track.stop());
    stream = null;
  }
  els.cameraVideo.srcObject = null;
  els.cameraBtn.textContent = "Start Sensor";
  resetVisionTracking();
  setVisionStatus("", true);
  if (state.visionEnabled) {
    refreshAttitudeCommand();
    renderCommand();
  }
  if (collapseView) {
    setCameraViewOpen(false);
  }
}

function processCamera() {
  if (!stream || !els.cameraVideo.videoWidth) {
    cameraFrame = requestAnimationFrame(processCamera);
    return;
  }

  const now = performance.now();
  if (now - visionTracker.lastFrameMs < VISION_PROCESS_INTERVAL_MS) {
    cameraFrame = requestAnimationFrame(processCamera);
    return;
  }
  visionTracker.lastFrameMs = now;
  const canvas = els.cameraCanvas;
  const ctx = canvas.getContext("2d");
  ctx.drawImage(els.cameraVideo, 0, 0, canvas.width, canvas.height);
  const markers = findVisualMarkers(ctx, canvas);
  updateVisionTracks(markers, now, canvas);
  drawVisionOverlay(ctx, canvas, markers, now);

  syncControlsFromState();
  renderCommand();

  cameraFrame = requestAnimationFrame(processCamera);
}

function fetchStatus() {
  fetch("/api/status")
    .then((response) => response.json())
    .then(renderStatus)
    .catch((error) => pushLocalEvent(`status fetch failed: ${error.message}`, "warn"));
}

function startLoops() {
  setInterval(() => sendState(), 50);
  setInterval(sendAllTargetStates, 250);
  setInterval(() => postJson("/api/heartbeat", {}), 500);
  setInterval(fetchStatus, 1000);
  requestAnimationFrame(pollGamepad);
}

function main() {
  initElements();
  setupEvents();
  setupControls();
  setupTabs();
  setupKeyboard();
  renderCommand();
  drawTelemetryChart();
  fetchStatus();
  startLoops();
  window.addEventListener("beforeunload", () => {
    navigator.sendBeacon("/api/command", JSON.stringify({ command: "land_all" }));
  });
}

document.addEventListener("DOMContentLoaded", main);
