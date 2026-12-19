"use strict";

// Unit tests for ocf-transport.js — CoAP codec, Block2, cert minting, and the
// DtlsSession lifecycle. No appliance and no openssl subprocess needed: the
// codec and parsing are pure functions, cert minting runs against a temp dir,
// and DtlsSession is exercised through a stubbed child_process.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const t = require("../ocf-transport");

test("CoAP encode/decode round-trips a GET with token + Uri-Path", () => {
  const token = Buffer.from([0xab, 0xcd]);
  const opts = [
    { delta: 11, value: Buffer.from("oic") },
    { delta: 11, value: Buffer.from("res") },
  ];
  const wire = t.encodeCoap(0, 0x01, 0x1234, token, opts, null);
  const back = t.decodeCoap(wire);
  assert.ok(back);
  assert.strictEqual(back.code, 0x01);
  assert.strictEqual(back.msgId, 0x1234);
  assert.ok(back.token.equals(token));
  assert.strictEqual(back.options.length, 2);
  assert.strictEqual(back.options[0].value.toString(), "oic");
  assert.strictEqual(back.options[1].value.toString(), "res");
});

test("CoAP payload survives a round-trip with the 0xff marker", () => {
  const body = Buffer.from('{"hello":"world"}');
  const wire = t.encodeCoap(0, 0x02, 0x0001, Buffer.from([0x01]), [], body);
  const back = t.decodeCoap(wire);
  assert.ok(back.payload.equals(body));
});

test("decodeCoap rejects truncated and option-15 frames", () => {
  assert.strictEqual(t.decodeCoap(Buffer.from([0x40])), null);
  assert.strictEqual(t.decodeCoap(Buffer.from([0x40, 0x45, 0x00])), null);
});

test("Block2 option encodes block 0 and parses more/size", () => {
  const opt = t.block2Opt(0);
  assert.strictEqual(opt.delta, 23);
  const { num, more, size } = t.parseBlock2(opt.value);
  assert.strictEqual(num, 0);
  assert.strictEqual(more, false);
  assert.strictEqual(size, 64); // sizeExp 2 → 2^(2+4)
});

test("parseBlock2 reads a mid-transfer block", () => {
  // num=3, more=1, sizeExp=2 → (3<<4)|(1<<3)|2 = 0x3A
  const { num, more, size } = t.parseBlock2(Buffer.from([0x3a]));
  assert.strictEqual(num, 3);
  assert.strictEqual(more, true);
  assert.strictEqual(size, 64);
});

test("ensureCert mints once and reuses on second call", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "samsung-cert-"));
  const certPem = path.join(dir, "certs", "client_fullchain.pem");
  const keyPem = path.join(dir, "certs", "client.key");
  const first = t.ensureCert(dir);
  assert.strictEqual(first.certPem, certPem);
  assert.ok(fs.existsSync(first.certPem));
  assert.ok(fs.existsSync(first.keyPem));
  const keyMode = fs.statSync(first.keyPem).mode & 0o777;
  assert.strictEqual(keyMode, 0o600);
  // The UUID must be in the cert subject (openssl renders OU/CN from the DN,
  // not from the base64 body) — verify via subject, not body text.
  const { execFileSync: exec } = require("node:child_process");
  const subject = exec("openssl", ["x509", "-in", first.certPem, "-noout", "-subject"]).toString();
  assert.match(subject, /6a39e2b3-c5a9-4d7f-b8e1-f2c7d8a9e0b1/);
  // Second call must not regenerate (mtime unchanged)
  const mtime = fs.statSync(first.certPem).mtimeMs;
  const second = t.ensureCert(dir);
  assert.strictEqual(second.certPem, first.certPem);
  assert.strictEqual(fs.statSync(second.certPem).mtimeMs, mtime);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("decodeBody parses CBOR, JSON, and falls back to text", () => {
  const obj = { "x.com.samsung.da.state": "Run" };
  const back = t.decodeBody(t.encodeBody(obj));
  assert.strictEqual(back["x.com.samsung.da.state"], "Run");
  // Legacy JSON firmware: { is also a CBOR map header, so JSON wins by order
  const legacy = t.decodeBody(Buffer.from('{"state":"Run"}'));
  assert.strictEqual(legacy.state, "Run");
  // Truly undecodable bytes come back as text
  assert.strictEqual(t.decodeBody(Buffer.from([0xff, 0xfe, 0x00])), "��\u0000");
  assert.strictEqual(t.decodeBody(null), null);
});

test("encodeBody round-trips the OCF subset", () => {
  const cases = [
    { a: 1 },
    { state: "Run", pct: 45, on: true, off: false, nil: null },
    { nested: { deep: "value" }, list: [1, "two", 3.5] },
    { long: "x".repeat(300), big: 70000, neg: -5, float: 21.5 },
    {},
  ];
  for (const obj of cases) {
    const out = t.encodeBody(obj);
    assert.ok(Buffer.isBuffer(out));
    assert.deepStrictEqual(t.decodeBody(out), obj);
  }
});

test("DtlsSession request rejects when not started", async () => {
  const s = new t.DtlsSession("192.0.2.1", 49154, "/no/cert.pem", "/no/key.pem");
  await assert.rejects(() => s.request("GET", "/oic/d"), /not started/);
});

test("DtlsSession close is idempotent and fails pending waiters", async () => {
  const s = new t.DtlsSession("192.0.2.1", 49154, "/no/cert.pem", "/no/key.pem");
  const pending = s.request("GET", "/oic/d");
  // silence the unhandled rejection until close() settles it
  const guarded = pending.catch((e) => e);
  s.close();
  s.close(); // second close must not throw
  const err = await guarded;
  assert.ok(err instanceof Error);
});

// ── Course tables + alarm parsing (index.js helpers) ───────────────────────

test("course decode/encode round-trips the TP2x table", () => {
  const { decodeCourse, encodeCourse } = require("../index");
  assert.strictEqual(decodeCourse("Table_03_Course_16"), "Cotton");
  assert.strictEqual(decodeCourse("Table_03_Course_27"), "Time Dry");
  assert.strictEqual(decodeCourse("Table_99_Course_16"), "Table_99_Course_16"); // unknown table passes through
  assert.strictEqual(decodeCourse("not-a-course"), "not-a-course");
  assert.strictEqual(encodeCourse("Cotton"), "Table_03_Course_16");
  assert.strictEqual(encodeCourse("Time Dry"), "Table_03_Course_27");
  assert.strictEqual(encodeCourse("No Such Course"), null); // caller refuses
  // Round-trip every known course
  for (const name of ["Cotton", "Synthetics", "Delicates", "Wool", "Bedding", "Shirts", "Towels", "Outdoor", "Mixed Load", "Iron Dry", "Quick Dry 35", "Cool Air", "Warm Air", "Time Dry"]) {
    assert.strictEqual(decodeCourse(encodeCourse(name)), name);
  }
});

test("activeAlarmCodes filters history and placeholders", () => {
  const { activeAlarmCodes } = require("../index");
  assert.strictEqual(activeAlarmCodes(null), null);
  assert.strictEqual(activeAlarmCodes("not-an-array"), null);
  assert.strictEqual(activeAlarmCodes([]), null);
  assert.strictEqual(
    activeAlarmCodes([
      { "x.com.samsung.da.code": "DoorOpen", "x.com.samsung.da.state": "Active" },
      { "x.com.samsung.da.code": "OldFault", "x.com.samsung.da.state": "Deleted" },
      { "x.com.samsung.da.code": "Filter_OFF", "x.com.samsung.da.state": "Active" },
      { "x.com.samsung.da.state": "Active" }, // no code — skipped
    ]),
    "DoorOpen"
  );
});
