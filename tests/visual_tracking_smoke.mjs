import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

globalThis.document = {
  addEventListener() {},
  getElementById() { return null; },
};
globalThis.window = { addEventListener() {} };
Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });

const source = fs.readFileSync(new URL("../dashboard/web/app.js", import.meta.url), "utf8");
vm.runInThisContext(`${source}\n;globalThis.__visionTest = {
  els,
  findVisualMarkers,
  resetVisionTracking,
  updateVisionTracks,
  visionTracker,
  targetVisionCorrections,
  activeLinks,
  attacksEnabled,
  applyLeadershipPresentation,
  displayTargetLabel,
  renderOneLink,
  formatLinkAge,
  formatLinkDuration,
  formatLiveLatency,
  applyCommandSnapshot,
  getActiveTargetForTest() { return activeTarget; },
  setActiveTargetForTest(target) {
    activeTarget = target;
    state = targetStates[target];
    rawAxes = targetRawAxes[target];
    visionCorrection = targetVisionCorrections[target];
  },
  setSelectionStateForTest(version, hydrated) {
    selectionVersion = version;
    commandStateHydrated = hydrated;
  },
  setElectedLeaderForTest(value) { electedLeaderActive = value; },
};`, { filename: "app.js" });

const api = globalThis.__visionTest;
api.els.visionInvertX = { checked: false };
api.els.visionInvertY = { checked: false };
Object.assign(api.activeLinks, {
  leader: { active: true },
  follower: { active: true },
  malicious: { active: true },
});
api.setActiveTargetForTest("leader");

[
  "leaderLinkLabel", "followerLinkLabel", "targetLeaderTitle", "targetLeaderRoute",
  "targetFollowerTitle", "targetFollowerRoute", "leaderCardTitle", "followerCardTitle",
  "authMetricLabel", "authMetric", "throttleValue", "rollValue", "pitchValue",
  "yawValue", "altitudeValue", "commandSummary",
  "commandPanelTitle",
  "followerAuth", "followerAlt", "followerRoll", "followerPitch", "followerReject",
  "followerMpu", "followerTof", "followerPwm",
].forEach((id) => { api.els[id] = { textContent: "" }; });
api.els.commandPanel = { classList: { toggle() {} } };
api.setElectedLeaderForTest(true);
api.applyLeadershipPresentation();
assert.equal(api.els.targetLeaderTitle.textContent, "1 Elected Leader");
assert.equal(api.els.targetFollowerRoute.textContent, "Unavailable while elected");
assert.equal(api.els.leaderCardTitle.textContent, "Elected Leader");
assert.equal(api.displayTargetLabel("leader"), "Elected Leader");
api.setElectedLeaderForTest(false);
api.applyLeadershipPresentation();
assert.equal(api.els.targetLeaderTitle.textContent, "1 Leader");
assert.equal(api.els.targetFollowerRoute.textContent, "via Leader");
assert.equal(api.formatLinkAge(42), "~0 ms ago");
assert.equal(api.formatLinkAge(376), "~500 ms ago");
assert.equal(api.formatLinkDuration(1234), "~1,250 ms");
assert.equal(api.formatLinkDuration(10750), "~11,000 ms");

assert.equal(api.formatLiveLatency(73), "73 ms");
assert.equal(api.formatLiveLatency(null), "n/a");
assert.equal(api.attacksEnabled(), false,
  "attack controls must stay locked when Leader is selected");
api.setActiveTargetForTest("malicious");
assert.equal(api.attacksEnabled(), true,
  "attack controls should unlock for a connected Malicious target");
api.setSelectionStateForTest(2, true);
api.applyCommandSnapshot({ activeTarget: "leader", selectionVersion: 1, targets: {} });
assert.equal(api.getActiveTargetForTest(), "malicious",
  "a stale command snapshot must not restore the previously selected target");
api.setActiveTargetForTest("leader");

const canvas = { width: 120, height: 90 };
const pixels = new Uint8ClampedArray(canvas.width * canvas.height * 4);
function greenBox(x0, y0, width, height) {
  for (let y = y0; y < y0 + height; y += 1) {
    for (let x = x0; x < x0 + width; x += 1) {
      const index = (y * canvas.width + x) * 4;
      pixels[index] = 25;
      pixels[index + 1] = 190;
      pixels[index + 2] = 35;
      pixels[index + 3] = 255;
    }
  }
}

greenBox(12, 18, 18, 18);
greenBox(51, 30, 18, 18);
greenBox(90, 48, 18, 18);
const markers = api.findVisualMarkers({ getImageData: () => ({ data: pixels }) }, canvas);
assert.equal(markers.length, 3, "three separated green markers should be detected");

api.resetVisionTracking();
let now = 0;
function frame(points) {
  now += 34;
  api.updateVisionTracks(
    points.map(([x, y, count = 36]) => ({ x, y, count, width: 18, height: 18 })),
    now,
    canvas,
  );
}

for (let index = 0; index < 12; index += 1) frame([[20, 30]]);
assert.equal(api.visionTracker.tracks.leader.registered, true);
assert.equal(api.visionTracker.tracks.follower.registered, false);

for (let index = 0; index < 12; index += 1) frame([[20, 30], [60, 40]]);
assert.equal(api.visionTracker.tracks.follower.registered, true);

for (let index = 0; index < 5; index += 1) frame([[45, 30], [60, 40]]);
assert.equal(api.targetVisionCorrections.leader.valid, true);
assert.ok(api.targetVisionCorrections.leader.rollDeg10 < 0,
  "rightward displacement should produce a bounded left correction by default");
assert.ok(Math.abs(api.targetVisionCorrections.leader.rollDeg10) <= 180);

frame([[60, 40]]);
assert.equal(api.targetVisionCorrections.leader.valid, true,
  "one missed frame should coast instead of dropping the correction");

for (let index = 0; index < 12; index += 1) frame([[60, 40]]);
assert.equal(api.targetVisionCorrections.leader.valid, false);
assert.equal(api.targetVisionCorrections.leader.rollDeg10, 0,
  "a lost identity must return to neutral");

api.resetVisionTracking();
Object.assign(api.activeLinks, {
  leader: { active: true },
  follower: { active: false },
});
for (let index = 0; index < 12; index += 1) frame([[20, 30]]);
assert.equal(api.visionTracker.tracks.leader.registered, true);
for (let index = 0; index < 12; index += 1) frame([[20, 30], [100, 55]]);
assert.equal(api.visionTracker.tracks.follower.registered, false,
  "an offline follower must not block registration");

console.log("visual tracking smoke test passed");
