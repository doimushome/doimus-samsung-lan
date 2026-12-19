"use strict";

// doimus-samsung-lan — OCF/CoAP LAN discovery.
//
// Samsung appliances listen on UDP 5683 for the public OCF resource
// directory: a GET on /oic/res advertises each device's secure DTLS port
// and its device type (rt=... annotations). No auth is required for this
// step, so discovery is zeroth-order cheap and non-technical friendly:
//
//   1. multicast GET /oic/res on 5683 → responses name their secure port
//   2. unicast GET /oic/res per host (fallback when multicast can't leave
//      the container bridge — Docker Desktop/macOS), then Block2-reassemble
//      multi-block directory reads.
//
// The response's source port is how we learn the ephemeral DTLS port
// (usually 49154–49160). Returns { ip, port, deviceType } candidates ready
// for the schema pick-list (`discover` action).
//
// Wire note: CoAP GET over plain UDP is message-id + token + CBOR/CBOR.
// This module stays dependency-free (node:dgram only) — DTLS + CBOR
// parsing for the authenticated session lives in index.js's transport.

const dgram = require("node:dgram");
const os = require("node:os");

const OCF_PORT = 5683;
const OCF_MULTICAST = "224.0.1.187"; // All-CoAP-Nodes site-local
const DISCOVER_TIMEOUT_MS = 4000;
const SWEEP_BUDGET_MS = 14000; // plugin actions must answer within 20s

// Minimal CoAP GET for /oic/res: header 4B + token + options.
// Version 1, Type 0 (CON), TKL 2, Code 0.01 (GET), Message ID random.
function buildResQuery() {
  const token = Buffer.from([0xab, 0xcd]);
  const msgId = Math.floor(Math.random() * 0xffff);
  const header = Buffer.alloc(4);
  header.writeUInt8(0x42, 0); // ver=1, type=CON, tkl=2
  header.writeUInt8(0x01, 1); // code GET
  header.writeUInt16BE(msgId, 2);
  // Uri-Path option: delta 11 (Uri-Path), length 3, value "oic"
  // Uri-Path option: delta 0, length 3, value "res"
  const opts = Buffer.from([0xb3, 0x6f, 0x69, 0x63, 0x03, 0x72, 0x65, 0x73]);
  return { query: Buffer.concat([header, token, opts]), msgId };
}

// Parse a CoAP response enough to answer: is this an /oic/res answer
// carrying link-format endpoints? Returns { linksRaw, srcPort } or null.
function parseResResponse(msg, rinfo) {
  if (!msg || msg.length < 4) return null;
  const code = msg.readUInt8(1);
  // 2.05 Content or 2.01 Created — anything 2.xx counts as a live OCF answer
  if ((code >> 5) !== 2) return null;
  const tkl = msg.readUInt8(0) & 0x0f;
  const payloadMarker = msg.indexOf(0xff, 4 + tkl);
  const linksRaw = payloadMarker >= 0
    ? msg.subarray(payloadMarker + 1).toString("utf8")
    : "";
  return { linksRaw, srcPort: rinfo.port, ip: rinfo.address };
}

// CoRE link-format carries href + rt + ep/if annotations, e.g.
// </oic/res>;ct=40,</oic/d>;rt="oic.d.washer";...;<coaps://IP:PORT>;...
// Pull the device type (rt="oic.d.*") and the coaps endpoint port out.
function extractCandidate(linksRaw, fallback) {
  const rtMatch = /rt="([^"]*oic\.d\.[a-z]*)"/.exec(linksRaw || "");
  const portMatch = /coaps?:\/\/[^:]*:(\d+)/.exec(linksRaw || "");
  const secMatch = /;sec=(\d+)/.exec(linksRaw || "");
  return {
    ip: fallback.ip,
    port: portMatch ? Number(portMatch[1]) : secMatch ? Number(secMatch[1]) : fallback.srcPort,
    deviceType: rtMatch ? rtMatch[1] : null,
    name: null, // resolved later via /oic/d over DTLS, not in the public dir
  };
}

// Multicast GET /oic/res — the happy path on host-networked hubs (Pi).
function multicastDiscover(log, timeoutMs = DISCOVER_TIMEOUT_MS) {
  const socket = dgram.createSocket({ type: "udp4", reuseAddr: true });
  const found = new Map();
  const { query } = buildResQuery();

  const finish = () => {
    socket.removeAllListeners("message");
    try { socket.close(); } catch { /* already closed */ }
  };

  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      finish();
      resolve([...found.values()]);
    }, timeoutMs);

    socket.on("error", (err) => {
      log?.("warn", `OCF discovery socket error: ${err.message}`);
      clearTimeout(timer);
      finish();
      resolve([...found.values()]);
    });

    socket.on("message", (msg, rinfo) => {
      const parsed = parseResResponse(msg, rinfo);
      if (!parsed || found.has(parsed.ip)) return;
      found.set(parsed.ip, extractCandidate(parsed.linksRaw, parsed));
    });

    socket.bind(OCF_PORT, () => {
      try {
        socket.addMembership(OCF_MULTICAST);
        socket.send(query, 0, query.length, OCF_PORT, OCF_MULTICAST);
      } catch (e) {
        log?.("warn", `OCF multicast send failed: ${e.message}`);
      }
    });

    // Guard unref so discovery can't hold the process open
    timer.unref();
  });
}

// Local subnets worth sweeping (RFC-1918, minus docker-bridge noise).
function localSubnets() {
  const nets = [];
  for (const addrs of Object.values(os.networkInterfaces())) {
    for (const a of addrs || []) {
      if (a.family !== "IPv4" || a.internal) continue;
      if (a.address.startsWith("172.17.") || a.address.startsWith("172.18.")) continue; // docker
      const prefix = a.address.split(".").slice(0, 3).join(".");
      if (!nets.includes(prefix)) nets.push(prefix);
    }
  }
  return nets;
}

// Unicast sweep: GET /oic/res on every host in the local /24(s).
// Chunked across event-loop ticks (64 targets per chunk) so a /24
// doesn't monopolise the loop. Budgeted at 14s so the hub action
// timeout (20s) is never hit.
async function sweepDiscover(log, timeoutMs = SWEEP_BUDGET_MS) {
  const prefixes = localSubnets();
  if (!prefixes.length) {
    log?.("warn", "No local subnets found; skipping sweep");
    return [];
  }
  const socket = dgram.createSocket({ type: "udp4", reuseAddr: true });
  const found = new Map();
  const { query } = buildResQuery();
  let stopped = false;

  const finish = () => {
    stopped = true;
    socket.removeAllListeners("message");
    try { socket.close(); } catch { /* already closed */ }
  };

  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      finish();
      resolve([...found.values()]);
    }, timeoutMs);
    timer.unref();

    socket.on("error", (err) => {
      log?.("warn", `OCF sweep socket error: ${err.message}`);
      clearTimeout(timer);
      finish();
      resolve([...found.values()]);
    });

    socket.on("message", (msg, rinfo) => {
      const parsed = parseResResponse(msg, rinfo);
      if (!parsed || found.has(parsed.ip)) return;
      found.set(parsed.ip, extractCandidate(parsed.linksRaw, parsed));
      if (log) log("debug", `OCF sweep found ${parsed.ip}`);
    });

    socket.bind(0, () => {
      const targets = [];
      for (const prefix of prefixes) {
        for (let i = 1; i <= 254; i++) targets.push(`${prefix}.${i}`);
      }
      const CHUNK = 64;
      let next = 0;
      const sendChunk = () => {
        if (stopped) return;
        const end = Math.min(next + CHUNK, targets.length);
        for (; next < end; next++) {
          try { socket.send(query, 0, query.length, OCF_PORT, targets[next]); }
          catch { /* host unreachable — normal for a sweep */ }
        }
        if (next < targets.length) setImmediate(sendChunk);
      };
      setImmediate(sendChunk);
    });
  });
}

// Primary entrypoint: multicast first, fall back to sweep when the
// multicast can't leave the container bridge (Docker Desktop/macOS).
// A short timeoutMs shrinks BOTH legs proportionally — a 50 ms budget
// means a fast "nothing here" answer, not a fast multicast + full sweep.
async function discoverDevices(log, timeoutMs = DISCOVER_TIMEOUT_MS) {
  const legMs = Math.min(timeoutMs, Math.ceil(timeoutMs / 2));
  const viaMulticast = await multicastDiscover(log, legMs);
  if (viaMulticast.length) return viaMulticast;
  log?.("info", "OCF multicast found nothing; sweeping local subnets");
  return sweepDiscover(log, legMs);
}

module.exports = { discoverDevices, multicastDiscover, sweepDiscover, localSubnets, buildResQuery, parseResResponse, extractCandidate, OCF_PORT };
