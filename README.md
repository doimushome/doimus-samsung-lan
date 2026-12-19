# doimus-samsung-lan

Doimus plugin for Samsung SmartThings appliances — local LAN control over CoAP/DTLS without the cloud.

**Protocol reference:** [QuiteYellow/SmartThings-Local](https://github.com/QuiteYellow/SmartThings-Local) (Python library), [mbillow/localthings](https://github.com/mbillow/localthings) (HA integration built on top).

## What it does

Connects to Samsung connected appliances (washers, dryers, ovens, refrigerators, air conditioners, dehumidifiers, microwaves, dishwashers, robot vacuums) via **authenticated CoAP over DTLS** on your local network. No cloud account needed at runtime.

### Supported appliance classes

| Class | Examples | Entities | Controls |
|-------|----------|----------|----------|
| Washer | WW11DG, WW11DB7B34GWU3-class | State, program, temp, spin speed, delay end, energy, alarm, child lock | Start/pause/stop, program select, spin speed, delay timer |
| Dryer | DV5000T, DV90T | State, course, dry level, dry time, energy, alarm, child lock | Start/pause/stop, course selection, dry level, wrinkle prevent |
| Oven | NV7000BS-class | Cavity temp, mode, cook time, light, door, alarm | Set temp/mode/time + send, toggle light |
| Refrigerator | ARTIK051, TP1X_REF_21K | Zone temps, door state, filter status | Zone temperature setpoints |

All classes register as a single `appliance` device type; no per-class subtypes exist yet.

### Firmware families

Descriptors are firmware-family-specific. Each descriptor hardcodes the resource layout of one controller board:

| Family | Board ID | Auth Path | Coverage |
|--------|----------|-----------|----------|
| **tp2x** (newer) | `DA_WM_TP2_20_COMMON` | AC14K_M self-signed cert | Full read/write, tested on dryer+washer |
| **tp1x** (medium) | `DA_WM_TP1_21` | AC14K_M self-signed cert | Read confirmed, writes untested |
| **artik051** (older) | `DA-REF-ART-COMMON` | Legacy bootstrap (removed) | Minimal tree, port 49155 |
| **OCF-PKI** (newest) | Tizen 7 (2026) | No working client cert yet | Unsupported |

Firmware family is not auto-detected yet: the capability mapping and `Table_03` course table target the tp2x board, and other families report whichever sensors their resource tree exposes.

## Protocol details

### Transport stack

```
Application (OCF resources, CBOR tags)
        ↕
  CoAP (RFC 7252): GET, POST, SUBSCRIBE, DELETE over reliable transport
        ↕
  DTLS 1.2 (RFC 6347): ECDHE-ECDSA key exchange, AES-128-GCM cipher
        ↕
  UDP: multicast discovery on 5683 → authenticated session on ephemeral port (49154–49160)
```

### Authentication

AC14K_M-compatible firmware accepts a client certificate whose Subject DN carries UUID `6a39e2b3-c5a9-4d7f-b8e1-f2c7d8a9e0b1`. On supported devices the signer is not checked — only the ACE entry (`perm=31` on `href=*`). Self-signed works fine. For devices that validate the chain, use `python setup_cert.py --fallback` in the smartthings-local repo to generate an AC14K_M-intermediate-signed cert.

OCF-PKI firmware (newer Tizen 7 models like Bespoke AI Laundry Combo WD53DBA900HZ) rejects this profile entirely. These require either a SmartThings app OAuth token yielding PSK credentials, or completing the OTM (Ownership Transfer Method) flow. Not supported in v1.

### Resource paths

Critical state under Samsung's custom namespace `x.com.samsung.da.*`:
- `/operational/state/vs/0` — machine state, progress, remaining time
- `/power/vs/0` — power on/off
- `/course/vs/0` — active cycle course (Table_XX_Course_YY format)
- `/remotectrl/vs/0` — remote control enable flag
- `/kidslock/vs/0` — child lock
- `/energy/consumption/vs/0` — instantaneous + cumulative power
- `/alarms/vs/0` — fault codes array
- `/wifi/status/vs/0` — RSSI

The `/vs/0` suffix is Samsung-specific and required for both reads and writes. Standard OCF paths (without `/vs/0`) accept subscription registration silently but never fire push notifications.

### Polling strategy

OBSERVE subscriptions work but go silent when the appliance can't reach Samsung's cloud. Tiered polling is the structural answer:

| Tier | Interval (active) | Interval (idle) | Paths | Rationale |
|------|-------------------|-----------------|-------|-----------|
| Hot | 0.5s | 1s | `/operational/state/vs/0` | Remaining time ticks every second during active cycles |
| Warm | — | 15s | power, course, energy, alarms, diagnostics | State rarely changes outside active cycles |
| Sweep | — | 300s | `/device/0` | Full batch refresh for any missed states |
| Diag | — | 120s | WiFi status | RSSI moves infrequently |

Empirical ceiling: ~14 req/s per appliance. Well within margin.

### Known limitations

- One active DTLS session per appliance peer. Second handshake drops the first.
- DTLS flakiness: appliance occasionally closes sessions after Block2 reads or POST writes. Handled with exponential reconnect (1s → 30s).
- Power switch (mains rocker), remote-control-enable button — hardware-gated controls even the cloud app can't flip remotely.

## Development

### Prerequisites

- Node.js 18+ (standard Doimus plugin runtime)
- openssl CLI with DTLS support (ships with the hub image and dev container)
- A Samsung OCF appliance for testing (or simulator — none exists yet)

### Transport (ocf-transport.js)

Zero npm dependencies. Pure-Node CoAP codec (header/token/options/Block2/Observe) + CBOR subset for OCF payloads + an `openssl s_client -dtls1_2` subprocess bridge carrying the client cert:

- **Certs** live in `certs/` (gitignored), minted once on first start via `openssl req -x509` — no network, no Samsung contact, key never leaves disk (`0600`).
- **Port learning**: the ephemeral DTLS port (usually 49154–49160) is read from the public `/oic/res` directory before every session — never hardcoded.
- **Auth proof**: every session opens with `GET /oic/sec/acl` — an anonymous peer gets `4.01`, an authorized cert gets `2.05`.
- **Resilience**: a dead mid-write session is dropped so the next poll reconnects cleanly; plaintext `ping()` stays below the auth layer (a bare DTLS handshake proves nothing — appliances answer with no client cert at all).

### Setup flow (non-technical users)

1. Install from the catalog — no config needed.
2. First launch runs a background scan (~8s) and registers whatever washer/dryer/oven it finds, named by type. No IP typing.
3. The config sheet's **Scan** button returns the same pick-list (`Tap Scan to find Samsung appliances on your network`) — manual IP only as fallback, DHCP moves followed silently via background re-scan.

### Run tests

```bash
npm test
```

### Add new appliance class

1. Capture resources: use `capture_resources.py` from smartthings-local on a live unit
2. Map resources to Doimus capabilities in `index.js` → `WASHER_DRYER_ENTITIES` pattern
3. Write command handlers following the existing template
4. Add to the device type enum and register the appropriate UI descriptor

## License

MIT
