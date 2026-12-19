"use strict";

// doimus-samsung-lan — Samsung SmartThings appliances over CoAP/DTLS.
//
// Protocol reference: https://github.com/QuiteYellow/SmartThings-Local
// Auth profile: AC14K_M-compatible firmware (self-signed cert with UUID in Subject DN).
// Firmware families: tp2x (newer laundry), tp1x (older), artik051 (legacy fridge).
//
// NOTE: The DTLS transport, CBOR encoding, and OCF resource parsing live in
// ocf-transport.js: CoAP codec + Block2 + an `openssl s_client -dtls1_2`
// subprocess bridge carrying the AC14K_M client cert. This file implements the
// lifecycle, config handling, device registration, polling tiers, command
// dispatching, and the discover/testConfig actions on top of it.

const { discoverDevices } = require("./discover");
const {
  ensureCert, DtlsSession, decodeBody, encodeBody,
  coapGetPlain, coapGetPlainBlockwise,
} = require("./ocf-transport");

const MAX_POLL_MS = 60000; // ceiling while the device is offline
const REQUEST_TIMEOUT_MS = 5000;

let active = null;
let disposeCommand = null;
let disposeAction = null;
let log = null;
let __transportOverride = null; // test seam: set before start(), consumed during start()

// ── AC14K_M client identity ───────────────────────────────────────────────────
// The AC14K_M UUID is a cloud service identity baked into every compatible
// Samsung home appliance's ACE (Access Control Entry). On supported firmware
// families, the signer is not checked — only the ACL entry matters. The cert
// itself is minted at runtime by ocf-transport.ensureCert() (self-signed leaf
// with the UUID in OU + CN, key 0600 under certs/). See: docs/certificates.md
// in the smartthings-local repo.

// ── Appliance capability mappings ─────────────────────────────────────────────
// Course tables and per-family write surfaces. Extended as new appliance
// types are tested against live hardware.
//
// Dryer course codes (TP2x board, captured 2026-05-29 by dialing every course
// on a DA_WM_TP2_20_COMMON DV5000T). Other boards report different Table_NN —
// capture a fresh table per family before enabling course select for it.
const COURSE_TABLES = {
  Table_03: {
    0x16: "Cotton", 0x18: "Synthetics", 0x19: "Delicates", 0x1a: "Wool",
    0x1b: "Bedding", 0x1c: "Shirts", 0x1d: "Towels", 0x1e: "Outdoor",
    0x1f: "Mixed Load", 0x20: "Iron Dry", 0x23: "Quick Dry 35",
    0x24: "Cool Air", 0x25: "Warm Air", 0x27: "Time Dry",
  },
};

function decodeCourse(s) {
  if (typeof s !== "string" || !s.includes("_Course_")) return s;
  const [table, codeHex] = s.split("_Course_");
  const code = parseInt(codeHex, 16);
  return (COURSE_TABLES[table] && COURSE_TABLES[table][code]) || s;
}

function encodeCourse(name) {
  for (const table of Object.values(COURSE_TABLES)) {
    for (const [code, label] of Object.entries(table)) {
      if (label === name) {
        const tableName = Object.keys(COURSE_TABLES).find((t) => COURSE_TABLES[t] === table);
        return `${tableName}_Course_${Number(code).toString(16).toUpperCase().padStart(2, "0")}`;
      }
    }
  }
  return null; // unknown course — caller refuses rather than POSTing garbage
}

// Washer/Dryer entities (TP2x board reference)
const WASHER_DRYER_ENTITIES = {
  // Write handlers: topic_suffix → (payload, links) → path_segs + body_dict
  commands: {
    cmd_operational: {
      handler: (p) => {
        if (["Run", "Pause", "Ready"].includes(p))
          return [["operational", "state", "vs", "0"], { "x.com.samsung.da.state": p }];
        return null;
      },
    },
    cmd_course: {
      handler: (p) => {
        const code = encodeCourse(p);
        if (!code) return null;
        return [["st", "dryercourse", "vs", "0"], { "x.com.samsung.da.st.dryerMode": code }];
      },
    },
    cmd_dry_level: {
      handler: (p, links) => {
        const rep = (links && typeof links.get === "function" ? links.get("/washer/vs/0") : links?.["/washer/vs/0"]) || {};
        const supported = rep["x.com.samsung.da.supportedDryLevel"] || ["None", "1", "2", "3"];
        if (!supported.includes(p)) return null;
        return [["washer", "vs", "0"], { "x.com.samsung.da.dryLevel": p }];
      },
    },
    cmd_delay_end: {
      handler: (p) => {
        try {
          const hours = parseFloat(p);
          if (hours < 0 || hours > 24) return null;
          const mins = Math.round(hours * 60);
          const h = Math.floor(mins / 60);
          const m = mins % 60;
          return [
            ["operational", "state", "vs", "0"],
            { "x.com.samsung.da.delayEndTime": `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:00` },
          ];
        } catch {
          return null;
        }
      },
    },
    cmd_wrinkle_prevent: {
      handler: (p) => {
        if (["On", "Off"].includes(p))
          return [["washer", "vs", "0"], { "x.com.samsung.da.wrinklePrevent": p }];
        return null;
      },
    },
  },
};

// ── Transport ─────────────────────────────────────────────────────────────────
// Samsung uses CoAP over DTLS (UDP), NOT HTTP. The transport must:
// 1. Discover ports: multicast UDP 5683 → /oic/res → extract secure endpoint port
// 2. Probe DTLS: ClientHello to discovered port → verify server responds
// 3. Authenticate: present AC14K_M cert (or PSK) → GET /oic/sec/acl returns 2.05
// 4. Read state: GET /device/0 (Block2 transfer for large directory)
// 5. Subscribe: SUBSCRIBE /<class>/vs/0 for OBSERVE push notifications
// 6. Poll fallback: when OBSERVE goes silent without cloud route, use tiered polling
// 7. Write: POST /<path>/vs/0 with CBOR-encoded body
//
// Library options for the transport layer:
//   - Option 1: subprocess bridge to Python smartthings-local lib (fastest to validate)
//   - Option 2: node-coap + native openssl bindings for pure JS DTLS
//   - Option 3: Go binary for DTLS layer, stdin/stdout IPC from Node.js

function samsungTransport(config, pluginDir = __dirname) {
  const ip = config.ip;

  // Resolved lazily on first use: the secure port is learned from /oic/res,
  // the session is started on first authenticated call.
  let securePort = Number(config.port) || 0;
  let session = null;
  let certPair = null;

  async function ensureSession() {
    if (session) return session;
    if (!securePort) {
      // Learn the ephemeral DTLS port from the public directory (no auth).
      const body = await coapGetPlainBlockwise(ip, 5683, "/oic/res", { timeoutMs: REQUEST_TIMEOUT_MS });
      const text = body.toString("utf8");
      const m = /coaps?:\/\/[^:]*:(\d+)/.exec(text) || /;sec=(\d+)/.exec(text);
      securePort = m ? Number(m[1]) : 0;
      if (!securePort) throw new Error(`Could not learn the secure port from /oic/res on ${ip}`);
    }
    certPair = certPair || ensureCert(pluginDir);
    session = new DtlsSession(ip, securePort, certPair.certPem, certPair.keyPem);
    session.start();
    // Prove the cert authorizes: an anonymous peer gets 4.01 here.
    const acl = await session.get("/oic/sec/acl", { timeoutMs: REQUEST_TIMEOUT_MS });
    void acl;
    return session;
  }

  function dropSession() {
    try { session?.close(); } catch { /* already gone */ }
    session = null;
  }

  return {
    // Batch read all resources from /device/0 (Block2 for large trees)
    async getState() {
      const s = await ensureSession();
      const body = await s.getBlockwise("/device/0", { timeoutMs: REQUEST_TIMEOUT_MS });
      const tree = decodeBody(body);
      // Normalize to the { href: { key: value } } links shape flattenLinks reads.
      if (tree && typeof tree === "object" && !Array.isArray(tree)) return tree;
      return { "/device/0": tree };
    },

    // POST to specific path with CBOR body
    async setResource(pathSegments, bodyDict) {
      const s = await ensureSession();
      const uri = `/${pathSegments.join("/")}`;
      try {
        await s.post(uri, encodeBody(bodyDict), { timeoutMs: REQUEST_TIMEOUT_MS });
      } catch (err) {
        // A dead session mid-write usually means the appliance rebooted or the
        // DTLS peer timed out — drop it so the next poll reconnects cleanly.
        if (/exited|closed|timed out|ECONN/i.test(err.message || "")) dropSession();
        throw err;
      }
    },

    // Subscribe to OBSERVE for push updates (RFC 7641; firmware may omit the option)
    async subscribe(pathSegments) {
      const s = await ensureSession();
      const uri = `/${pathSegments.join("/")}`;
      // Observe option 6, value 0 (register). observe.js-style: fire-and-forget
      // registration; pushes arrive as unsolicited datagrams on the session.
      await s.request("GET", uri, {
        extraOpts: [{ delta: 6, value: Buffer.from([0x00]) }],
        timeoutMs: REQUEST_TIMEOUT_MS,
      });
    },

    // Stateless liveness: plaintext GET /oic/d — no DTLS state allocated.
    // A completed DTLS handshake alone proves nothing (appliances answer with
    // no client cert), so ping deliberately stays below the auth layer.
    async ping() {
      const res = await coapGetPlain(ip, securePort || 5683, "/oic/d", { timeoutMs: REQUEST_TIMEOUT_MS });
      if ((res.code >> 5) !== 2) throw new Error(`Appliance answered ${res.code.toString(16)}`);
    },

    // Test seam surface: close the session without killing the plugin.
    __close() { dropSession(); },
  };
}

// Test seam: swap the transport factory. Set BEFORE start() to replace
// the initial transport, or AFTER start() to hot-swap the active client.
function __setTransport(factory) {
  if (active) active.client = factory(active.config); // hot-swap the live client
  else __transportOverride = factory; // staged — start() consumes it
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// Human label for a discovery candidate: "Dryer (192.168.1.50)" when the
// public directory names the device type, else the bare address.
function labelFor(d) {
  const kind = (d.deviceType || "").replace(/^oic\.d\./, "");
  const pretty = { washer: "Washer", refrigerator: "Fridge", oven: "Oven" }[kind]
    || (kind ? kind[0].toUpperCase() + kind.slice(1) : null);
  return pretty ? `${pretty} (${d.ip})` : d.ip;
}

function makeDeviceId(config) {
  return `samsung-${config.ip}`;
}

// Build the flat sensor dict from raw links data
function flattenLinks(links) {
  const g = (href, k, d = null) => ((links[href] || {})[k] !== undefined ? links[href][k] : d);

  const samState = g("/operational/state/vs/0", "x.com.samsung.da.state");
  const progress = g("/operational/state/vs/0", "x.com.samsung.da.progress");
  const remaining = g("/operational/state/vs/0", "x.com.samsung.da.remainingTime");
  const powerW = g("/energy/consumption/vs/0", "x.com.samsung.da.instantaneousPower");
  const cumWh = g("/energy/consumption/vs/0", "x.com.samsung.da.cumulativePower");

  const powerWatt = typeof powerW === "number" && powerW < 0 ? 0 : powerW;

  return {
    machine_state: samState === "Run" || samState === "Running" ? "active"
      : samState === "Pause" || samState === "Paused" ? "pause"
      : samState === "Ready" || samState === "End" ? "idle"
      : samState || "unknown",
    progress: progress || "Idle",
    progress_percentage: parseInt(g("/operational/state/vs/0", "x.com.samsung.da.progressPercentage") || 0),
    completion_time: remaining || null,
    completion_minutes: remaining
      ? (() => { try { const [h, m, s] = remaining.split(":").map(Number); return h * 60 + m + (s > 0 ? 1 : 0); } catch { return null; } })()
      : null,
    delay_end_time: g("/operational/state/vs/0", "x.com.samsung.da.delayEndTime"),
    alarm_code: activeAlarmCodes(g("/alarms/vs/0", "x.com.samsung.da.items")),
    alarm_active: activeAlarmCodes(g("/alarms/vs/0", "x.com.samsung.da.items")) !== null,
    power_watts: powerWatt,
    energy_kwh: cumWh !== null ? +(cumWh / 1000).toFixed(2) : null,
    child_lock: g("/kidslock/vs/0", "x.com.samsung.da.kidsLock"),
    remote_control: g("/remotectrl/vs/0", "x.com.samsung.da.remoteControlEnabled"),
    dry_level: g("/washer/vs/0", "x.com.samsung.da.dryLevel"),
    dry_time: g("/washer/vs/0", "x.com.samsung.da.dryTime"),
    dryer_mode: decodeCourse(g("/st/dryercourse/vs/0", "x.com.samsung.da.st.dryerMode")),
    dryer_type: g("/washer/vs/0", "x.com.samsung.da.dryerType"),
    wrinkle_prevent: g("/washer/vs/0", "x.com.samsung.da.wrinklePrevent"),
    wifi_rssi: g("/wifi/status/vs/0", "rssi"),
    firmware_update_available: String(g("/otninformation/vs/0", "x.com.samsung.da.newVersionAvailable")).toLowerCase() === "true",
  };
}

// Fault channel: the resource is level-triggered — every notification carries
// the full set. Rows in state `Deleted` are retained history, and `<Name>_OFF`
// rows are per-type placeholders; both mean "not firing".
function activeAlarmCodes(items) {
  if (!Array.isArray(items)) return null;
  const codes = [];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const code = item["x.com.samsung.da.code"];
    if (!code) continue;
    if (String(item["x.com.samsung.da.state"] ?? "").toLowerCase() === "deleted") continue;
    if (String(code).toLowerCase().endsWith("_off")) continue;
    codes.push(String(code));
  }
  return codes.length ? codes.join(",") : null;
}

// ── Polling ───────────────────────────────────────────────────────────────────
// Tiered polling: hot tier during active cycles, warm tier for idle sensors.
// OBSERVE push works but goes silent when appliance can't reach Samsung cloud,
// so polling is the structural answer regardless.

async function refresh(state) {
  if (state.inflight || state.stopped) return;
  state.inflight = true;
  try {
    const links = await state.client.getState();
    state.links = links; // command handlers read the live board list from here
    const flat = flattenLinks(links);
    state.lastState = flat; // drives the hot/warm tier switch in schedule()

    // Apply to current device OR split into sub-devices by class
    state.api.updateDeviceState(state.deviceId, {
      online: true,
      ...Object.fromEntries(Object.entries(flat).filter(([k]) => !["machine_state", "progress", "progress_percentage", "completion_time", "completion_minutes"].includes(k))),
    });

    // Separate sensor broadcast for rich states
    state.api.updateDeviceState(state.deviceId, {
      machine_state: flat.machine_state,
      progress: flat.progress,
      progress_percentage: flat.progress_percentage,
      completion_time: flat.completion_time,
      completion_minutes: flat.completion_minutes,
    });

    // Reset backoff on success
    state.hotBackoff = state.hotBaseMs;
    state.warmBackoff = state.warmBaseMs;
  } catch (err) {
    log("warn", `Poll failed: ${err.message}`);
    state.api.updateDeviceState(state.deviceId, { online: false });
    // A refused handshake mid-poll usually means the address moved (DHCP):
    // re-scan in the background and re-point instead of backing off forever.
    if (/ECONNREFUSED|EHOSTUNREACH|ETIMEDOUT|timeout/i.test(err.message || "")) {
      rescanLater(state);
    }
    state.hotBackoff = Math.min(state.hotBackoff * 2, MAX_POLL_MS);
    state.warmBackoff = Math.min(state.warmBackoff * 2, MAX_POLL_MS);
  } finally {
    state.inflight = false;
    schedule(state);
  }
}

// When the appliance stops answering, it usually moved (DHCP lease change),
// not died. One debounced background re-scan finds it at the new address;
// the device id is rebuilt from the candidate so polling follows it.
function rescanLater(state) {
  if (state.stopped || state._rescanPending) return;
  state._rescanPending = true;
  setTimeout(async () => {
    state._rescanPending = false;
    if (state.stopped) return;
    try {
      const found = await discoverDevices((lvl, msg) =>
        state.api.log(lvl, `[Samsung] ${msg}`)
      );
      const match = pickLike(found);
      if (match && match.ip !== state.config.ip) {
        state.api.log("info", `[Samsung] Appliance moved to ${match.ip}; following it.`);
        state.config.ip = match.ip;
        state.deviceId = makeDeviceId(state.config);
      }
    } catch (err) {
      state.api.log("warn", `[Samsung] Re-scan failed: ${err.message}`);
    }
  }, 30000).unref();
}

// First candidate with a washer/fridge/oven type wins; else the first hit.
function pickLike(found) {
  return found.find((d) => /washer|refrigerator|oven/.test(d.deviceType || ""))
    || found[0] || null;
}

function schedule(state) {
  if (state.stopped) return;
  // Hot poll fires more frequently when machine_state === 'active'
  const isRunning = state.lastState?.machine_state === "active";
  const intervalMs = isRunning ? state.hotBackoff : state.warmBackoff;
  state.timer = setTimeout(() => refresh(state), intervalMs);
  state.timer.unref();
}

// Test seam: run one poll deterministically
function __pollOnce() {
  return active ? refresh(active) : Promise.resolve();
}

// ── Setup actions ─────────────────────────────────────────────────────────────

function wireActions(api) {
  return api.onAction(async (action, params) => {
    const config = api.getConfig() || {};

    // App Scan button → returns pick-list candidates [{ ip, name }]
    // Runs before any config is saved, so errors speak plainly.
    // params.timeoutMs lets tests run a fast scan; production uses the default.
    if (action === "discover") {
      const timeoutMs = Number(params?.timeoutMs) || undefined;
      const found = await discoverDevices(
        (lvl, msg) => api.log(lvl, `[Samsung] ${msg}`),
        timeoutMs
      );
      if (!found.length) {
        // Empty list, not an error: the app shows "no devices found" and
        // the user can retry or type the address by hand.
        return { candidates: [] };
      }
      return {
        candidates: found.map((d) => ({
          ip: d.ip,
          name: labelFor(d),
        })),
      };
    }

    if (action === "testConfig") {
      if (!config.ip)
        return { ok: false, message: "Tap Scan first, then pick your appliance from the list." };
      // Prefer the live client when one is connected — the test then exercises
      // the exact session the plugin polls through. Otherwise build a fresh one.
      let transportClient;
      try {
        transportClient = active && active.client ? active.client : samsungTransport(config);
        await transportClient.ping();
        return { ok: true, message: `Appliance ${config.ip} is reachable on your network.` };
      } catch (err) {
        return { ok: false, message: `Could not reach ${config.ip}: ${err.message}` };
      }
    }

    throw new Error(`unknown action: ${action}`);
  });
}

// ── Lifecycle ────────────────────────────────────────────────────────────────

function start(config, api) {
  log = (level, msg) => api.log(level, `[Samsung] ${msg}`);

  // Registered before config check: unconfigured plugin answers "Test connection"
  // with a useful message instead of timing out.
  disposeAction = wireActions(api);

  // Runtime state block: api, client, device ids, timers, backoff counters
  active = {
    api,
    client: null,
    deviceId: null,
    config,
    timer: null,
    hotBackoff: 1000, // 1s — active cycle polling
    hotBaseMs: 1000,
    warmBackoff: 15000, // 15s — idle sensor polling
    warmBaseMs: 15000,
    inflight: false,
    stopped: true,
    lastState: null,
  };

  if (!config.ip) {
    // No address saved yet: start with a background scan so the first launch
    // registers the appliance on its own. Short budget here — the app's
    // Scan button runs the full sweep on demand. Tests reach this path with
    // config.scanBudgetMs set low; production uses the default.
    const scanBudget = Number(config.scanBudgetMs) || 8000;
    log("info", "No appliance configured; scanning the network for Samsung appliances...");
    discoverDevices((lvl, msg) => api.log(lvl, `[Samsung] ${msg}`), scanBudget).then((found) => {
      if (!active || active.stopped) return;
      const match = pickLike(found);
      if (!match) {
        log("warn", "No Samsung appliances found. Tap Scan in the config sheet, or type the address by hand.");
        return;
      }
      active.config.ip = match.ip;
      active.deviceId = makeDeviceId(active.config);
      api.registerDevice({
        id: active.deviceId,
        name: config.name || labelFor(match),
        type: "appliance",
        capabilities: ["on", "online", "machine_state"],
        state: { on: false, online: true, machine_state: "unknown" },
      });
      log("info", `Found ${labelFor(match)} — polling started.`);
      schedule(active);
    }).catch((err) => log("warn", `Startup scan failed: ${err.message}`));
    return;
  }

  const deviceId = makeDeviceId(config);
  const client = __transportOverride ? __transportOverride(config) : samsungTransport(config);
  __transportOverride = null; // consumed — each start() gets a fresh seam
  const hotBaseMs = Math.max(1, Number(config.poll_hot_seconds) || 1) * 1000;
  const warmBaseMs = Math.max(5, Number(config.poll_warm_seconds) || 15) * 1000;

  // Register the main switch/sensor device
  api.registerDevice({
    id: deviceId,
    name: config.name || "Samsung Appliance",
    type: "appliance",
    capabilities: ["on", "online", "machine_state"],
    state: { on: false, online: true, machine_state: "unknown" },
  });

  // Command handler — routes app commands to the correct /vs/0 path
  // References active.client (not closure `client`) so __setTransport swaps work.
  disposeCommand = api.onCommand(async (id, key, value) => {
    if (id !== deviceId) return;

    const client = active.client;
    if (!client) {
      log("warn", "No transport connected");
      return;
    }

    // Handle simple on/off toggle
    if (key === "on") {
      try {
        await client.setResource(["operational", "state", "vs", "0"], {
          "x.com.samsung.da.state": value ? "Run" : "Ready",
        });
        active.api.updateDeviceState(deviceId, { on: value });
      } catch (err) {
        log("error", `Failed to set on=${value}: ${err.message}`);
      }
      return;
    }

    // Route through command handlers defined in WASHER_DRYER_ENTITIES.commands
    const handlerKey = Object.keys(WASHER_DRYER_ENTITIES.commands).find((hk) =>
      hk.endsWith(key)
    );
    if (handlerKey) {
      const cmdDef = WASHER_DRYER_ENTITIES.commands[handlerKey];
      try {
        // Live board list from the last poll — validates course/dry-level
        // against what the appliance actually reports. Empty before first poll.
        const result = cmdDef.handler(value, active.links || {});
        if (result) {
          await client.setResource(result[0], result[1]);
        } else {
          log("error", `Invalid value for ${key}: ${value}`);
        }
      } catch (err) {
        log("error", `Failed to set ${key}=${value}: ${err.message}`);
      }
    }
  });

  active.client = client;
  active.links = {};
  active.deviceId = deviceId;
  active.hotBaseMs = hotBaseMs;
  active.warmBaseMs = warmBaseMs;
  active.stopped = false;
  active.hotBackoff = hotBaseMs;
  active.warmBackoff = warmBaseMs;
  // OBSERVE push where the firmware sends it; tiered polling covers the rest.
  // Best-effort: a subscribe failure must never block the first poll, and the
  // callbacks must survive stop() nulling the module-level log.
  if (typeof client.subscribe === "function") {
    const logNow = log;
    const thisStart = active;
    client.subscribe(["operational", "state", "vs", "0"]).then(
      () => { if (active === thisStart) logNow("info", "Subscribed to operational state push updates."); },
      (err) => { if (active === thisStart) logNow("warn", `Push subscribe failed, polling only: ${err.message}`); }
    );
  }
  schedule(active);
}

function setConfig(config) {
  const api = active && active.api;
  if (!api) return;
  stop();
  start(config, api);
}

function stop() {
  if (active) {
    active.stopped = true;
    if (active.timer) clearTimeout(active.timer);
    // Close the DTLS session so no openssl subprocess outlives the plugin —
    // a stale session also holds the appliance's single peer slot.
    try { active.client?.__close?.(); } catch { /* already gone */ }
    active = null;
  }
  if (disposeCommand) {
    disposeCommand();
    disposeCommand = null;
  }
  if (disposeAction) {
    disposeAction();
    disposeAction = null;
  }
  log = null;
  __transportOverride = null;
}

module.exports = { start, setConfig, stop, __setTransport, __pollOnce, labelFor, pickLike, decodeCourse, encodeCourse, activeAlarmCodes };
