"use strict";

// doimus-samsung-lan — OCF/CoAP over DTLS transport.
//
// Samsung appliances speak CoAP (RFC 7252) inside DTLS 1.2 sessions (RFC 6347)
// over UDP. Auth is a client certificate whose Subject DN carries the AC14K_M
// UUID baked into every compatible appliance's ACE — the signer is not checked
// on supported firmware, so a locally-minted self-signed leaf authorizes.
//
// Transport shape: one `openssl s_client -dtls1_2` subprocess per appliance.
// stdin bytes become DTLS application data, stdout bytes are the decrypted
// replies. CoAP framing (header/token/options/Block2) and CBOR payloads are
// pure JS in this file — the only subprocess dependency is openssl itself,
// which ships with the hub image and the dev container.
//
// Certs live in <plugin>/certs/ (gitignored). Minted once on first start via
// `openssl req -x509` — no network, no Samsung contact, key never leaves disk.
//
// This module never touches the hub API: it is driven by index.js's
// samsungTransport() wrapper, which maps CoAP resources to Doimus state.

const { spawn, execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const dgram = require("node:dgram");

const CLIENT_UUID = "6a39e2b3-c5a9-4d7f-b8e1-f2c7d8a9e0b1";
const OCF_PORT = 5683;
const COAP_TIMEOUT_MS = 5000;
const MAX_BLOCKS = 32;
const MAX_PAYLOAD = 64 * 1024;

// ── Cert minting ─────────────────────────────────────────────────────────────
// Self-signed RSA-2048 leaf, UUID in OU + CN + SAN. Mirrors setup_cert.py's
// default path (SHA-256, no CA). Minted once; reused across restarts.

function certDir(baseDir) {
  const dir = path.join(baseDir, "certs");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function ensureCert(baseDir) {
  const dir = certDir(baseDir);
  const certPem = path.join(dir, "client_fullchain.pem");
  const keyPem = path.join(dir, "client.key");
  if (fs.existsSync(certPem) && fs.existsSync(keyPem)) return { certPem, keyPem };
  const subj = `/OU=uuid:${CLIENT_UUID}/CN=uuid:${CLIENT_UUID}`;
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPem, "-out", certPem, "-days", "3650",
    "-subj", subj, "-addext", `subjectAltName=DNS:uuid:${CLIENT_UUID}`,
  ], { stdio: ["ignore", "ignore", "pipe"] });
  fs.chmodSync(keyPem, 0o600);
  return { certPem, keyPem };
}

// ── CoAP codec ───────────────────────────────────────────────────────────────
// Minimal CON/ACK + GET/POST + Uri-Path + Content-Format + Block2 + Observe.
// Enough for /oic/res, /oic/d, /device/0 and every /xxx/vs/0 resource.

let nextMsgId = Math.floor(Math.random() * 0xffff);
function allocMsgId() {
  nextMsgId = (nextMsgId + 1) & 0xffff;
  return nextMsgId;
}

function encodeUintOpt(value) {
  if (value === 0) return Buffer.alloc(0);
  const bytes = [];
  let v = value;
  while (v > 0) { bytes.unshift(v & 0xff); v >>>= 8; }
  return Buffer.from(bytes);
}

// options: [{ delta (absolute number), value: Buffer }]
function encodeCoap(type, code, msgId, token, options, payload) {
  const header = Buffer.alloc(4);
  header.writeUInt8((1 << 6) | (type << 4) | (token.length & 0x0f), 0);
  header.writeUInt8(code, 1);
  header.writeUInt16BE(msgId, 2);
  const parts = [header, token];
  let lastOpt = 0;
  const sorted = [...options].sort((a, b) => a.delta - b.delta);
  for (const { delta, value } of sorted) {
    const d = delta - lastOpt;
    lastOpt = delta;
    const vb = Buffer.isBuffer(value) ? value : Buffer.from(value);
    const dn = d < 13 ? d : d < 269 ? 13 : 14;
    const ln = vb.length < 13 ? vb.length : vb.length < 269 ? 13 : 14;
    const ext = [];
    if (dn === 13) ext.push(d - 13);
    else if (dn === 14) { const x = d - 269; ext.push((x >> 8) & 0xff, x & 0xff); }
    if (ln === 13) ext.push(vb.length - 13);
    else if (ln === 14) { const x = vb.length - 269; ext.push((x >> 8) & 0xff, x & 0xff); }
    parts.push(Buffer.from([(dn << 4) | ln, ...ext]), vb);
  }
  if (payload && payload.length) parts.push(Buffer.from([0xff]), payload);
  return Buffer.concat(parts);
}

function decodeCoap(msg) {
  if (!msg || msg.length < 4) return null;
  const tkl = msg.readUInt8(0) & 0x0f;
  const code = msg.readUInt8(1);
  const msgId = msg.readUInt16BE(2);
  const token = msg.subarray(4, 4 + tkl);
  const options = [];
  let pos = 4 + tkl;
  let lastOpt = 0;
  let payload = null;
  while (pos < msg.length) {
    if (msg.readUInt8(pos) === 0xff) { payload = msg.subarray(pos + 1); break; }
    const b = msg.readUInt8(pos++);
    let dn = (b >> 4) & 0x0f, ln = b & 0x0f;
    if (dn === 13) dn = msg.readUInt8(pos++) + 13;
    else if (dn === 14) { dn = msg.readUInt16BE(pos) + 269; pos += 2; }
    else if (dn === 15) return null;
    if (ln === 13) ln = msg.readUInt8(pos++) + 13;
    else if (ln === 14) { ln = msg.readUInt16BE(pos) + 269; pos += 2; }
    else if (ln === 15) return null;
    lastOpt += dn;
    options.push({ delta: lastOpt, value: msg.subarray(pos, pos + ln) });
    pos += ln;
  }
  return { type: (msg.readUInt8(0) >> 4) & 0x03, code, msgId, token, options, payload };
}

// Uri-Path "a/b/c" → options 11,11,11 (absolute deltas after sort)
function uriPathOpts(p) {
  return String(p).split("/").filter(Boolean).map((seg) => ({ delta: 11, value: Buffer.from(seg, "utf8") }));
}

function block2Opt(blockNum, sizeExp = 2) {
  const v = (blockNum << 4) | (0 << 3) | (sizeExp & 0x07);
  return { delta: 23, value: encodeUintOpt(v) };
}

function parseBlock2(optValue) {
  let v = 0;
  for (const b of optValue) v = (v << 8) | b;
  return { num: v >> 4, more: !!((v >> 3) & 1), size: 1 << ((v & 0x07) + 4) };
}

// ── Plaintext CoAP over UDP (discovery + pre-auth reads) ────────────────────

function coapGetPlain(ip, port, uriPath, { timeoutMs = COAP_TIMEOUT_MS, extraOpts = [] } = {}) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket("udp4");
    const msgId = allocMsgId();
    const token = Buffer.from([0xab, msgId & 0xff]);
    const query = encodeCoap(0, 0x01, msgId, token, [...uriPathOpts(uriPath), ...extraOpts], null);
    let done = false;
    const finish = (err, res) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { socket.close(); } catch { /* already closed */ }
      err ? reject(err) : resolve(res);
    };
    const timer = setTimeout(() => finish(new Error(`CoAP GET ${uriPath} timed out (${ip}:${port})`)), timeoutMs);
    timer.unref();
    socket.on("error", (e) => finish(e));
    socket.on("message", (msg) => {
      const res = decodeCoap(msg);
      if (!res || !res.token.equals(token)) return; // not our reply
      finish(null, res);
    });
    socket.send(query, 0, query.length, port, ip, (e) => { if (e) finish(e); });
  });
}

// GET with Block2 reassembly (multi-block /oic/res, /device/0).
async function coapGetPlainBlockwise(ip, port, uriPath, opts = {}) {
  const chunks = [];
  let blockNum = 0;
  for (let i = 0; i < MAX_BLOCKS; i++) {
    const res = await coapGetPlain(ip, port, uriPath, {
      ...opts,
      extraOpts: [...(opts.extraOpts || []), block2Opt(blockNum)],
    });
    if (!res || (res.code >> 5) !== 2) throw new Error(`CoAP GET ${uriPath} → code ${res ? res.code.toString(16) : "noresp"}`);
    if (res.payload) chunks.push(res.payload);
    const b2 = res.options.find((o) => o.delta === 23);
    if (!b2) break; // single block — no Block2 option echoed
    const { num, more } = parseBlock2(b2.value);
    if (!more) break;
    blockNum = num + 1;
  }
  const body = Buffer.concat(chunks);
  if (body.length > MAX_PAYLOAD) throw new Error(`Blockwise body too large (${body.length}B)`);
  return body;
}

// ── DTLS session via openssl s_client ────────────────────────────────────────
// One subprocess per appliance. stdin → DTLS app data, stdout → replies.
// -quiet strips session chatter; -ign_eof keeps the pipe open across polls.

class DtlsSession {
  constructor(ip, port, certPem, keyPem, { log = null } = {}) {
    this.ip = ip;
    this.port = port;
    this.certPem = certPem;
    this.keyPem = keyPem;
    this.log = log;
    this.proc = null;
    this.buf = Buffer.alloc(0);
    this.waiters = []; // [{ token, msgId, resolve, reject, timer }]
    this.closed = false;
  }

  start() {
    if (this.proc) return;
    const args = [
      "s_client", "-dtls1_2",
      "-connect", `${this.ip}:${this.port}`,
      "-cert", this.certPem, "-key", this.keyPem,
      "-quiet", "-ign_eof", "-verify", "0",
    ];
    this.proc = spawn("openssl", args, { stdio: ["pipe", "pipe", "pipe"] });
    this.proc.stdout.on("data", (chunk) => this._onData(chunk));
    this.proc.stderr.on("data", (chunk) => {
      const s = chunk.toString("utf8");
      if (/verify error|alert|handshake failure/i.test(s)) this.log?.("warn", `DTLS: ${s.trim().slice(0, 200)}`);
    });
    this.proc.on("error", (e) => this._failAll(new Error(`openssl spawn failed: ${e.message}`)));
    this.proc.on("exit", (code) => {
      if (!this.closed) this._failAll(new Error(`openssl s_client exited (code ${code})`));
    });
  }

  _onData(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    // CoAP messages are self-delimiting enough for a streaming parse: try to
    // decode from the front; on short buffer, wait for more.
    for (;;) {
      if (this.buf.length < 4) return;
      // Walk options to find the true message end (payload runs to next header
      // only when pipelined — s_client delivers discrete writes, so attempt a
      // full decode and treat trailing bytes as the next message).
      const res = decodeCoap(this.buf);
      if (!res) return; // need more bytes
      const consumed = this._measure(res);
      if (consumed > this.buf.length) return;
      this.buf = this.buf.subarray(consumed);
      this._dispatch(res);
      if (!this.buf.length) return;
    }
  }

  // Re-encode-free length: header + token + options + marker + payload.
  _measure(res) {
    let n = 4 + res.token.length;
    for (const o of res.options) n += 1 + o.value.length + (o.delta >= 13 ? 1 : 0) + (o.value.length >= 13 ? 1 : 0);
    if (res.payload) n += 1 + res.payload.length;
    return n;
  }

  _dispatch(res) {
    const i = this.waiters.findIndex((w) => w.token && res.token.equals(w.token));
    const w = i >= 0 ? this.waiters.splice(i, 1)[0] : null;
    if (!w) return; // unsolicited (OBSERVE push) — surfaced via onNotify
    clearTimeout(w.timer);
    if ((res.code >> 5) !== 2) w.reject(new Error(`CoAP ${w.uri} → ${res.code.toString(16)}`));
    else w.resolve(res);
  }

  _failAll(err) {
    const ws = this.waiters.splice(0);
    for (const w of ws) { clearTimeout(w.timer); w.reject(err); }
  }

  request(method, uriPath, { payload = null, contentFormat = 60, extraOpts = [], timeoutMs = COAP_TIMEOUT_MS } = {}) {
    if (this.closed || !this.proc) return Promise.reject(new Error("DTLS session not started"));
    const code = method === "GET" ? 0x01 : method === "POST" ? 0x02 : 0x04;
    const msgId = allocMsgId();
    const token = Buffer.from([0xcd, msgId & 0xff]);
    const opts = [...uriPathOpts(uriPath), ...extraOpts];
    if (payload) opts.push({ delta: 12, value: encodeUintOpt(contentFormat) }); // Content-Format
    const datagram = encodeCoap(0, code, msgId, token, opts, payload);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const i = this.waiters.findIndex((w) => w.token.equals(token));
        if (i >= 0) this.waiters.splice(i, 1);
        reject(new Error(`CoAP ${method} ${uriPath} timed out`));
      }, timeoutMs);
      timer.unref();
      this.waiters.push({ token, msgId, resolve, reject, timer, uri: uriPath });
      this.proc.stdin.write(datagram, (e) => { if (e) { clearTimeout(timer); reject(e); } });
    });
  }

  get(uriPath, opts) { return this.request("GET", uriPath, opts); }
  post(uriPath, body, opts = {}) { return this.request("POST", uriPath, { ...opts, payload: body }); }

  async getBlockwise(uriPath, opts = {}) {
    const chunks = [];
    let blockNum = 0;
    for (let i = 0; i < MAX_BLOCKS; i++) {
      const res = await this.request("GET", uriPath, { ...opts, extraOpts: [...(opts.extraOpts || []), block2Opt(blockNum)] });
      if (res.payload) chunks.push(res.payload);
      const b2 = res.options.find((o) => o.delta === 23);
      if (!b2) break;
      const { num, more } = parseBlock2(b2.value);
      if (!more) break;
      blockNum = num + 1;
    }
    const body = Buffer.concat(chunks);
    if (body.length > MAX_PAYLOAD) throw new Error(`Blockwise body too large (${body.length}B)`);
    return body;
  }

  close() {
    this.closed = true;
    this._failAll(new Error("DTLS session closed"));
    try { this.proc?.stdin.end(); } catch { /* already gone */ }
    try { this.proc?.kill("SIGTERM"); } catch { /* already gone */ }
    this.proc = null;
  }
}

// ── Payload helpers ──────────────────────────────────────────────────────────
// Minimal CBOR for the OCF subset Samsung uses: maps with text keys holding
// text / uint / float64 / bool / null values. Hand-rolled (~60 lines) because
// the `cbor` npm package's streaming decoder is broken for multi-byte values
// on this runtime, and OCF never needs the full spec (no tags, no bignums,
// no indefinite lengths). Legacy JSON firmware falls back to text.

function cborHead(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) { const b = Buffer.alloc(3); b.writeUInt8((major << 5) | 25, 0); b.writeUInt16BE(n, 1); return b; }
  const b = Buffer.alloc(5); b.writeUInt8((major << 5) | 26, 0); b.writeUInt32BE(n, 1); return b;
}

function cborEncodeVal(v) {
  if (v === null || v === undefined) return Buffer.from([0xf6]);
  if (typeof v === "boolean") return Buffer.from([v ? 0xf5 : 0xf4]);
  if (typeof v === "number") {
    if (Number.isInteger(v) && v >= 0) return cborHead(0, v);
    if (Number.isInteger(v) && v >= -24) return Buffer.from([0x20 | (-1 - v)]);
    const b = Buffer.alloc(9); b.writeUInt8(0xfb, 0); b.writeDoubleBE(v, 1); return b;
  }
  if (typeof v === "string") {
    const s = Buffer.from(v, "utf8");
    return Buffer.concat([cborHead(3, s.length), s]);
  }
  if (Buffer.isBuffer(v)) return Buffer.concat([cborHead(2, v.length), v]);
  if (Array.isArray(v)) {
    const items = v.map(cborEncodeVal);
    return Buffer.concat([cborHead(4, v.length), ...items]);
  }
  if (typeof v === "object") {
    const keys = Object.keys(v);
    const items = keys.flatMap((k) => [cborEncodeVal(k), cborEncodeVal(v[k])]);
    return Buffer.concat([cborHead(5, keys.length), ...items]);
  }
  throw new Error(`CBOR: cannot encode ${typeof v}`);
}

function cborDecodeVal(buf, pos) {
  const b = buf.readUInt8(pos.i++);
  const major = b >> 5, ai = b & 0x1f;
  const readArg = () => {
    if (ai < 24) return ai;
    if (ai === 24) return buf.readUInt8(pos.i++);
    if (ai === 25) { const v = buf.readUInt16BE(pos.i); pos.i += 2; return v; }
    if (ai === 26) { const v = buf.readUInt32BE(pos.i); pos.i += 4; return v; }
    if (ai === 27) { const hi = buf.readUInt32BE(pos.i), lo = buf.readUInt32BE(pos.i + 4); pos.i += 8; return hi * 0x100000000 + lo; }
    throw new Error(`CBOR: unsupported arg ${ai}`);
  };
  if (major === 0) return readArg();
  if (major === 1) return -1 - readArg();
  if (major === 2 || major === 3) {
    const n = readArg();
    const s = buf.subarray(pos.i, pos.i + n); pos.i += n;
    return major === 3 ? s.toString("utf8") : s;
  }
  if (major === 4) { const n = readArg(); return Array.from({ length: n }, () => cborDecodeVal(buf, pos)); }
  if (major === 5) {
    const n = readArg(); const o = {};
    for (let i = 0; i < n; i++) o[cborDecodeVal(buf, pos)] = cborDecodeVal(buf, pos);
    return o;
  }
  if (major === 7) {
    if (ai === 20) return false;
    if (ai === 21) return true;
    if (ai === 22 || ai === 23) return null;
    if (ai === 27) { const v = buf.readDoubleBE(pos.i); pos.i += 8; return v; }
    throw new Error(`CBOR: unsupported simple ${ai}`);
  }
  throw new Error(`CBOR: unsupported major ${major}`);
}

function decodeBody(body) {
  if (!body || !body.length) return null;
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  // Legacy JSON firmware sends text starting with { or [ — try that first,
  // since { also parses as a (wrong) CBOR map header.
  const first = buf[0];
  if (first === 0x7b || first === 0x5b) {
    try { return JSON.parse(buf.toString("utf8")); } catch { /* fall through to CBOR */ }
  }
  try { return cborDecodeVal(buf, { i: 0 }); }
  catch { return buf.toString("utf8"); }
}

function encodeBody(obj) {
  return cborEncodeVal(obj);
}

module.exports = {
  CLIENT_UUID, OCF_PORT,
  ensureCert, certDir,
  encodeCoap, decodeCoap, uriPathOpts, block2Opt, parseBlock2,
  coapGetPlain, coapGetPlainBlockwise,
  DtlsSession, decodeBody, encodeBody,
};
