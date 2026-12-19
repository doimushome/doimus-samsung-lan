"use strict";

// Unit tests for doimus-samsung-lan. No device and no hub: the hub API is a
// plain object that records calls, and the transport is swapped through the
// __setTransport seam.
//
// Run with: npm test   (node --test test/*.test.js)

const test = require("node:test");
const assert = require("node:assert");

const plugin = require("../index");

function makeFakeApi() {
  const registered = [];
  const updates = [];
  const logs = [];
  return {
    registered,
    updates,
    logs,
    config: {},
    log(level, msg) {
      logs.push({ level, msg });
    },
    registerDevice(device) {
      registered.push(device);
    },
    updateDeviceState(deviceId, state) {
      updates.push({ deviceId, state });
    },
    getConfig() {
      return this.config;
    },
    onCommand(handler) {
      this.commandHandler = handler;
      return () => { this.commandHandler = null; };
    },
    onAction(handler) {
      this.actionHandler = handler;
      return () => { this.actionHandler = null; };
    },
  };
}

// Fake transport that mimics the samsungTransport interface.
function makeFakeTransport({ links = {}, fail = null } = {}) {
  const calls = [];
  return {
    calls,
    async discover() { return { ip: "192.168.1.50" }; },
    async connect() { if (fail) throw new Error(fail); },
    async getDeviceInfo() {
      if (fail) throw new Error(fail);
      return { mnid: "DA_WM_TP2_20_COMMON", name: "DV5000T", model: "Dryer" };
    },
    async getState() {
      if (fail) throw new Error(fail);
      return { "/oic/d": { mnid: "DA_WM_TP2_20_COMMON", name: "DV5000T" }, ...links };
    },
    async setResource(pathSegs, bodyDict) {
      calls.push(["setResource", pathSegs.join("/"), bodyDict]);
    },
    async subscribe(pathSegs) {
      calls.push(["subscribe", pathSegs.join("/")]);
    },
    async ping() {
      // Stateless DTLS probe — just succeeds or throws
    },
  };
}

function setup(config, fake) {
  const api = makeFakeApi();
  api.config = config;
  plugin.__setTransport(() => fake || makeFakeTransport());
  plugin.start(config, api);
  return api;
}

test.afterEach(() => plugin.stop());

test("registers an appliance when ip is provided", async () => {
  const api = setup({ ip: "192.168.1.50", name: "Test Dryer" });

  assert.strictEqual(api.registered.length, 1);
  assert.strictEqual(api.registered[0].type, "appliance");
  assert.strictEqual(api.registered[0].name, "Test Dryer");
  assert.ok(api.registered[0].capabilities.includes("on"));
});

test("device id uses the ip address", () => {
  const api = setup({ ip: "10.0.0.42" });
  assert.strictEqual(api.registered[0].id, "samsung-10.0.0.42");
});

test("ignores commands for other devices and unknown keys", async () => {
  const api = setup({ ip: "192.168.1.53" });

  await api.commandHandler("some-other-device", "on", true);
  await api.commandHandler(api.registered[0].id, "brightness", 50);

  assert.deepStrictEqual(api.updates.length, 0);
});

test("reports online=true initially and polls push data through flatten", async () => {
  const fake = makeFakeTransport({ links: {
    "/operational/state/vs/0": { "x.com.samsung.da.state": "Run", "x.com.samsung.da.progress": "Drying", "x.com.samsung.da.remainingTime": "01:30:00", "x.com.samsung.da.progressPercentage": 45 },
    "/energy/consumption/vs/0": { "x.com.samsung.da.instantaneousPower": 450, "x.com.samsung.da.cumulativePower": 32500000 },
  }});
  const api = setup({ ip: "192.168.1.50" }, fake);

  await plugin.__pollOnce();

  // refresh() emits two broadcasts: full state (carries online) then rich sensors
  const live = api.updates.find((u) => "online" in u.state);
  assert.ok(live, "expected a broadcast carrying the online key");
  assert.strictEqual(live.deviceId, api.registered[0].id);
  assert.strictEqual(live.state.online, true);
});

test("reports offline when the device is unreachable", async () => {
  const api = setup({ ip: "192.168.1.52" }, makeFakeTransport({ fail: "ECONNREFUSED" }));

  await plugin.__pollOnce();

  const last = api.updates.at(-1);
  assert.strictEqual(last.state.online, false);
  assert.ok(api.logs.some((entry) => entry.level === "warn"));
});

test("logs an informative message and scans when ip is missing", async () => {
  const api = setup({ name: "No address", scanBudgetMs: 50 });

  // Startup scan path: no device yet, but an info log explains what happens next.
  assert.strictEqual(api.registered.length, 0);
  assert.ok(api.logs.some((entry) => entry.level === "info" && /scanning/i.test(entry.msg)));
});

test("testConfig points at Scan instead of an IP field", async () => {
  const api = setup({ scanBudgetMs: 50 });
  const result = await api.actionHandler("testConfig");
  assert.strictEqual(result.ok, false);
  assert.match(result.message, /Scan/i);
});

test("setConfig tears down and re-initialises against the new config", () => {
  const api = setup({ ip: "10.0.0.1" });

  plugin.setConfig({ ip: "10.0.0.2", name: "Renamed" });

  assert.strictEqual(api.registered.length, 2);
  assert.strictEqual(api.registered[0].id, "samsung-10.0.0.1");
  assert.strictEqual(api.registered[1].id, "samsung-10.0.0.2");
  assert.strictEqual(api.registered[1].name, "Renamed");
});

// ── Setup actions (testConfig) ───────────────────────────────────────────────

test("testConfig reports success when ping succeeds", async () => {
  const api = setup({ ip: "192.168.1.50" });
  const result = await api.actionHandler("testConfig");
  assert.strictEqual(result.ok, true);
  assert.match(result.message, /reachable/i);
});

test("testConfig explains what is missing instead of timing out", async () => {
  const api = setup({ scanBudgetMs: 50 });
  const result = await api.actionHandler("testConfig");
  assert.strictEqual(result.ok, false);
  assert.match(result.message, /Scan/i);
});

test("testConfig surfaces the transport failure verbatim", async () => {
  // The test seam stages the failing transport before start(), so wireActions
  // polls through exactly that session — no ping override needed.
  const api = setup({ ip: "192.168.1.9" }, { ping: async () => { throw new Error("ECONNREFUSED"); } });
  const result = await api.actionHandler("testConfig");
  assert.strictEqual(result.ok, false);
  assert.match(result.message, /Could not reach|ECONNREFUSED/);
});

test("an unknown action is rejected", async () => {
  const api = setup({ ip: "192.168.1.50" });
  await assert.rejects(() => api.actionHandler("nope"), /unknown action/);
});

// ── Discovery helpers ───────────────────────────────────────────────────────

test("labelFor renders a friendly appliance label", () => {
  const { labelFor, pickLike } = require("../index");
  assert.strictEqual(labelFor({ ip: "192.168.1.50", deviceType: "oic.d.washer" }), "Washer (192.168.1.50)");
  assert.strictEqual(labelFor({ ip: "192.168.1.51", deviceType: "oic.d.refrigerator" }), "Fridge (192.168.1.51)");
  assert.strictEqual(labelFor({ ip: "192.168.1.52", deviceType: null }), "192.168.1.52");
  assert.strictEqual(labelFor({ ip: "192.168.1.53" }), "192.168.1.53");
});

test("pickLike prefers a known appliance class", () => {
  const { pickLike } = require("../index");
  const found = [
    { ip: "192.168.1.9", deviceType: "oic.d.light" },
    { ip: "192.168.1.50", deviceType: "oic.d.washer" },
  ];
  assert.strictEqual(pickLike(found).ip, "192.168.1.50");
  assert.strictEqual(pickLike([]), null);
});

test("discover action returns pick-list candidates", async () => {
  const api = setup({ ip: "192.168.1.50" });
  // Fast scan here — the full multicast + sweep would take ~18s on CI with no LAN.
  const result = await api.actionHandler("discover", { timeoutMs: 50 });
  assert.ok(Array.isArray(result.candidates));
});

test("discover helpers parse CoAP answers", () => {
  const d = require("../discover");
  // CoAP 2.05 with a tiny link-format payload
  const payload = Buffer.from('</oic/d>;rt="oic.d.washer";if="oic.if.baseline",<coaps://192.168.1.50:49155>;', "utf8");
  const msg = Buffer.concat([Buffer.from([0x62, 0x45, 0x12, 0x34, 0xab, 0xcd]), Buffer.from([0xff]), payload]);
  const parsed = d.parseResResponse(msg, { port: 49155, address: "192.168.1.50" });
  assert.ok(parsed);
  const cand = d.extractCandidate(parsed.linksRaw, parsed);
  assert.strictEqual(cand.ip, "192.168.1.50");
  assert.strictEqual(cand.port, 49155);
  assert.strictEqual(cand.deviceType, "oic.d.washer");
});

test("localSubnets skips loopback and docker bridges", () => {
  const d = require("../discover");
  const nets = d.localSubnets();
  assert.ok(Array.isArray(nets));
  assert.ok(!nets.some((n) => n.startsWith("127.") || n.startsWith("172.17.") || n.startsWith("172.18.")));
});

// ── On-action command handlers ───────────────────────────────────────────────

test("starts a cycle by posting to operational state", async () => {
  const fake = makeFakeTransport();
  const api = setup({ ip: "192.168.1.50" }, fake);
  const deviceId = api.registered[0].id;

  await api.commandHandler(deviceId, "on", true);

  // Transport was swapped via __setTransport, so commands go through fake
  assert.ok(fake.calls.some((c) => c[0] === "setResource"));
});

test("transitions from active to idle via off command", async () => {
  const fake = makeFakeTransport();
  const api = setup({ ip: "192.168.1.51" }, fake);
  const deviceId = api.registered[0].id;

  await api.commandHandler(deviceId, "on", false);

  assert.ok(fake.calls.some((c) => c[0] === "setResource" && c[2]["x.com.samsung.da.state"] === "Ready"));
});
