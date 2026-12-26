# Athena back end: design

Status: reference implementation, written 2026-12-24 and revised after three independent reviews (security,
completeness, operations) and a security review of the finished code (2026-12-26). It follows
`docs/athena-remote-access-bible.md` (the bible) and issues 6, 8, 9, 10, 11, 13, 14 and 25. Nothing here has run on
the real Pi yet. Items marked UNVERIFIED need testing on the hardware.

## 1. Shape

One Kotlin service on the Pi 5 (4 GB), always on, plus a CLI (`athena-admin`) for the owner on the Pi.

- Kotlin 2.5, JVM bytecode 21 (runs on OpenJDK 21 or newer), Ktor 3.6 on Netty, kotlinx.serialization.
- SQLite (one file, WAL, `synchronous=FULL`) for users, sessions, audit log, metrics, settings and the vault.
- Bouncy Castle for Argon2id, Ed25519, X25519, ML-KEM and ML-DSA. Yubico `webauthn-server-core` for passkeys.
  `java-jwt` and `jwks-rsa` for Cloudflare Access tokens. The JDK `HttpClient` for every outbound call.
- No dependency injection framework: `AppComponents` builds everything with constructor arguments, so tests can
  swap any part. (The ucalgary server used a global Koin instance; explicit wiring is easier to test and read.)
- Packages follow the ucalgary server: `plugins/` (`Application.configureX()`), `routes/`, `services/`,
  `repository/`, `models/`, `connectors/`, `crypto/`, `tools/` (admin CLI), `util/`, `config/`.

Threads: SQLite runs on one dedicated thread (no locks needed). Argon2id runs on its own small pool. Every connector
call and every child process runs on `Dispatchers.IO` with a timeout. API requests never wait on a connector:
connectors are polled in the background and requests read the cached status and its age.

Memory: `-Xmx512m`. One Argon2id hash holds 128 MiB, and at most one runs per ingress (two in total). Start-up
refuses settings where `2 × argon2 memory + 160 MiB` exceeds the heap.

SD card wear: metrics are written once per 15 minutes, a session's last-seen time at most every 5 minutes and only
for user actions, failed logins only when they happen. The log gets changes and refusals, never successful GETs, and
a warning about refused requests at most once a minute. `synchronous=FULL` costs an
fsync per commit, which is fine because commits are rare, and it means an acknowledged sign-out, block, kill switch
or used code survives a power cut.

## 2. Ingress

The bible forbids port forwarding. Both listeners bind to loopback only (start-up refuses anything else):

| Ingress | Listener | Who connects | Client IP | Extra checks |
|---|---|---|---|---|
| `TUNNEL` | `127.0.0.1:880` | `cloudflared` (Athena's own tunnel unit) | `CF-Connecting-IP` | Valid Cloudflare Access JWT: RS256, exact issuer, our AUD, unexpired, `type=app`, email on the allowlist if one is set. Refused entirely while the kill switch is engaged |
| `PRIVATE` | `127.0.0.1:881` | `tailscale serve` (HTTPS) and processes on the Pi | Rightmost `X-Forwarded-For` entry when the socket is loopback, else the socket | Client IP must be in the allowed CIDRs. Requests carrying `CF-Connecting-IP`, `CF-Ray` or `Cf-Access-*` headers are refused (that means cloudflared was pointed at the wrong port). Optional: `Tailscale-User-Login` must equal `ATHENA_TAILSCALE_OWNER` |

Both ports are below 1024, and start-up refuses higher ones: any program on the Pi could take those while Athena is
down and collect passwords there. Athena believes what comes in on the ports, so `deploy/nftables/athena.nft` decides
who may connect at all: root and the cloudflared user to the tunnel port, root (which `tailscaled` runs as) to the
private one. `athena.service` loads these rules at every start and doesn't start without them. Watchdog keeps trying the ports itself, because reloading other firewall rules can take these away.

The ingress comes from the local port, never from a header. Every request's `Host` must be in
`ATHENA_ALLOWED_HOSTS` (blocks DNS rebinding). The result is `ClientContext(ip, ingress, place, userAgent, country)`.
`place` is `HOME`, `TAILNET`, `LOCAL` or `OUTSIDE`.

Plain LAN access without Tailscale is not supported: the cookies are `__Host-` (HTTPS only) and passkeys need a
secure context. Tailscale works on the LAN too.

## 3. Accounts and sign-in

### Accounts

Created only with `athena-admin user add` on the Pi (shell access is the boundary, as in the ucalgary server). The
command sets the password (12 to 256 characters) and the master password (at least 14 characters, different from the
password), enrols TOTP (shows the `otpauth://` URI and requires one valid code), and prints 10 recovery codes.
So no account ever exists with only a password. Passkeys are added later from a signed-in, elevated session.

Both passwords are peppered (HMAC-SHA-256 with a key derived from `ATHENA_SECRET_KEY`, separate labels for the login
and master passwords) and hashed with Argon2id (default m = 128 MiB, t = 3, p = 1; floor m = 64 MiB, t = 2). Hashes
with weaker parameters are re-hashed after a full successful sign-in, in the background.

### Sign-in flow (no password oracle)

1. `POST /api/auth/login {username, password}`. Unknown usernames hash a dummy so timing matches. The answer is always
   `200 {next: [factors], passkey: <options or null>}` plus a pre-auth cookie, **whether or not the password was
   right**. The pre-auth state lives in memory only (cap 256, 2 minute TTL, bound to ingress and client IP, at most 3
   factor attempts, single-use WebAuthn challenge).
2. `POST /api/auth/login/totp {code}`, `/passkey {credential}` or `/recovery {code}`. Wrong password (from step 1) or
   wrong factor: the same `401 sign_in_failed`.
3. Lockdown on: `next: ["master"]`, then `POST /api/auth/login/master {masterPassword}` lifts Lockdown (as the front
   end does). It never releases the kill switch.
4. Success: a new session cookie, pre-auth cookie cleared, the response carries the CSRF token and session info.

### Factor policy (`ATHENA_MFA_POLICY`)

- `passkey-outside` (default): on the TUNNEL ingress, once the user has a passkey for that host, only a passkey is
  accepted (real-time phishing proxies can relay TOTP and recovery codes, not passkeys). TOTP and recovery codes
  still work over Tailscale, so a lost phone is recoverable at home.
- `passkey`: passkey only, everywhere, once one exists for the host. Recovery is `athena-admin` on the Pi.
- `any`: any factor anywhere.

Passkeys are bound to a hostname (the WebAuthn RP ID). `ATHENA_WEBAUTHN_RP_IDS` lists one per hostname (for example
the Cloudflare name and the `ts.net` name); each credential stores its RP ID, and the RP is chosen from the request's
Host. A passkey made on one hostname does not work on the other, so enrol one on each.

### Limits (no lock-out-the-owner bug)

- Every try is counted before it is checked, so many at the same moment get no more tries than one after the other.
- Wrong-password attempts only throttle by client IP (IPv6 by /64, tailnet addresses one by one): 10 starts per 15
  minutes per IP, and a global cap of 60 per 15 minutes on the TUNNEL ingress. These buckets are in memory.
- Right password, wrong factor: counts toward the account block, and the phone gets "someone has your password".
  5 of them in an hour block sign-in for 1 hour **on that ingress only**, so an attacker on the internet can't lock the
  owner out over Tailscale. While blocked, answers stay the generic 401 (no oracle); the phone alert says how to clear
  it (`athena-admin user unblock`). Blocks are stored in SQLite.
- Changing the password or the master password asks for the old one, and gets 5 tries an hour as well.
- The request limits in front of the routes count per session, or per IP (as above) before sign-in, in a table of fixed size, so made-up addresses can't fill the memory. Sessions and the two ways in have their own parts of it.
- Argon2id: one permit per ingress, at most 4 waiting, 10 s wait, then `503 busy`. A flood on the tunnel can't stop
  a sign-in over Tailscale.

## 4. Sessions, CSRF and step-up

- Token: 32 random bytes in `__Host-athena_sid` (`HttpOnly; Secure; SameSite=Strict; Path=/`). Only its SHA-256 is
  stored. A session is bound to the ingress it was made on and the browser family (for example "Chrome on Windows")
  and, on the tunnel, the country (`CF-IPCountry`; a missing one doesn't match either). A request that doesn't match
  revokes the session, raises a critical alert and notifies the phone (a stolen cookie replayed elsewhere).
- Lifetimes: TUNNEL 1 h idle and 12 h absolute; PRIVATE 12 h idle and 7 days absolute. Only user actions count as
  activity: unsafe methods, and reads sent with `X-Athena-Interactive: 1`. Background polling does not keep a
  session alive.
- CSRF: three layers. `SameSite=Strict`; every unsafe request, whatever its path, needs an allowed `Origin` and must
  not be `Sec-Fetch-Site: cross-site`; signed-in unsafe requests need `X-CSRF-Token` equal to the session's token
  (constant-time). `GET /api/session` returns the token, so it survives a page reload.
- Step-up: `POST /api/auth/step-up {totp | passkey}` marks the session elevated for 5 minutes. The master password is
  never enough on its own. Under the passkey policies, step-up on the tunnel needs a passkey. 5 failed step-ups revoke
  the session, and each is counted before it is checked. Each TOTP time step is usable once across sign-in and step-up.
- Changing the password, a factor or recovery codes signs out every other session and notifies the phone.
- A new place (country plus /24 or /48 not seen in 90 days) marks the session flagged and raises the critical
  "Unfamiliar sign-in" alert. Every OUTSIDE sign-in notifies the phone.

## 5. Lockdown and the kill switch

Lockdown is a server-side switch. A fresh install starts locked.

- On: any session (`POST /api/lockdown`). Off: `POST /api/lockdown/off {masterPassword}`, or the master step at sign-in.
  5 wrong master passwords count like factor failures. Asking for the master password elsewhere (the kill switch, the
  crypto settings) checks it without opening the vault.
- While on: every action answers `423 lockdown`, except Lockdown off, sign out this device, and the kill switch. Reads
  go through one redactor with an allowlist of fields that stay visible (PC state, Mail MCP state, Pi-hole on/off, SD
  writable, alert titles, the names and places of signed-in devices, site name, theme); every other field is `null`
  and the response says `lockdown: true`. History answers `423`. The vault key is wiped from memory.

Kill switch (bible rule 8): `POST /api/killswitch` (allowed in Lockdown) or `athena-admin kill`.

1. In memory, at once: the TUNNEL listener refuses every request, whatever systemd says, the vault key is wiped, and
   systemd is told to stop the tunnel unit and the stream tunnel unit.
2. The flag is saved (database and a marker file). Athena keeps stopping the units at start-up and every few seconds
   while it is set.
3. Lockdown turns on, every TUNNEL session is revoked, the phone is told. The units are checked with `systemctl show`.
   If one is still up, or systemd doesn't know it, the response and a critical alert say so.

Each step runs even if an earlier one failed, and storage gets a few seconds, so a hanging SD card can't hold it up. A
release counts only once it is saved: one that ran out of time leaves the switch on. So does one during which the switch
is pressed again, from before the master password is checked until the end: every press is counted in the database, so
this also holds between the server and `athena-admin`.

`athena-admin kill` works with wrong settings, another secret key or a broken database: it leaves the marker file,
which is enough, and stops the units. `athena-ctl kill` tells systemd to stop them before the tool even starts, and
leaves the file itself if the tool couldn't.

Release: `POST /api/killswitch/release {masterPassword}` from an
elevated session on the PRIVATE ingress only, or `athena-admin unkill`. The Gmail MCP keeps its own tunnel unit, so
the kill switch doesn't take mail down. The deploy files also add `ConditionPathExists=!/var/lib/athena/killswitch`
to both tunnel units so they stay down across reboots, and `ConditionPathExists=/var/lib/athena/athena.db`, so that a
data drive that isn't mounted yet can't hide the marker file.

## 6. The vault (very sensitive data)

Data the owner keeps here is encrypted with a random 256-bit vault key, which is itself wrapped by a key derived from
the master password (Argon2id with the login's memory and at least one more pass, its own salt). The vault key exists
only in memory: it is unwrapped when Lockdown is turned off with the master password, and wiped when Lockdown turns on,
on the kill switch and at every restart. It is kept only if Lockdown is surely off, and a password check that was still
running when Lockdown was turned on, here or with `athena-admin`, can't undo it. When the Argon2id settings get
stronger, the key is wrapped again the next time the master password opens it. So a stolen SD card (with the env file)
still can't open the vault, and neither can a stolen session while Lockdown is on. Items are AES-256-GCM, bound to their
row id.

`GET /api/vault` (titles), `GET /api/vault/{id}`, `POST /api/vault`, `PUT /api/vault/{id}`, `DELETE /api/vault/{id}`.
All need an elevated session, are refused in Lockdown, and are audited without their contents. Changing the master
password re-wraps the vault key (the old master password is required; if it is forgotten the vault is gone).

## 7. Post-quantum crypto toggles

Quantum-safe already (symmetric, 256-bit): AES-256-GCM (vault, secrets at rest), SHA-256/HMAC (session tokens,
pepper, CSRF, hash chain) and Argon2id.

Classical public-key crypto that a future quantum computer could break, and what Athena does about each:

| Where | Today | Toggle |
|---|---|---|
| Encrypted backups (leave the Pi, so harvest-now-decrypt-later matters most) | Hybrid KEM to an offline recipient key | `crypto.kem`: `x25519`, `x25519-mlkem768` (default), `x25519-mlkem1024`. The minimum a recipient key must meet; a backup to a weaker key is refused |
| Audit checkpoints | Signed, anchored off the Pi | `crypto.signature`: `ed25519`, `ed25519-mldsa65` (default), `ed25519-mldsa87` |
| Cloudflare edge to browser | Cloudflare offers hybrid X25519MLKEM768 to browsers that support it | Not ours to set |
| cloudflared to Cloudflare | Set by `--post-quantum` in the cloudflared units in `deploy/systemd/` | `ATHENA_TUNNEL_POST_QUANTUM` reports it |
| Tailscale (WireGuard) | Not post-quantum | None available |
| Passkeys (ES256/RS256), Access JWTs (RS256) | Classical | None available in browsers yet |

Hybrid means both halves must be broken. `ATHENA_CRYPTO_FLOOR=hybrid` (default) refuses classic-only options.
Changing a toggle (`PUT /api/security/crypto`) needs an elevated session plus the master password, is refused in
Lockdown, is audited and notifies the phone. Cost on the Pi: one KEM per backup, one signature per hour.
Note: Cloudflare terminates TLS, so traffic through the tunnel is visible to Cloudflare whatever these settings say.
`GET /api/security/status` lists all of this.

## 8. Connectors

Each integration is a `Connector` with a background-polled `status()` (`ok`, `degraded`, `down`, `disabled`,
`auth_failed`) and the time it was checked. URLs come only from the environment. Outbound calls never follow
redirects, have 3 s timeouts and cap the response at 2 MiB. XML is parsed with DTDs and external entities off.
Child processes get an empty environment, a fixed argv (no shell), `--no-ask-password` for systemctl, and are killed
after their timeout.

| Connector | Talks to | Gives |
|---|---|---|
| `wol` | UDP broadcast, port 9 | Magic packet to the PC's wired MAC, sent 3 times |
| `lhm` | LibreHardwareMonitor web server (`/data.json`) | CPU package power, GPU power, CPU and GPU temperatures |
| `sunshine` | Sunshine `serverinfo` (port 47989, XML) and a TCP probe | PC up (Sunshine runs at the login screen as a service), and whether a stream is running (UNVERIFIED unpaired) |
| `moonlight-web` | moonlight-web-stream page | Whether the browser stream answers |
| `pihole` | Pi-hole v6 REST API | Blocking on/off (with a timer), 24 h of queries and blocked lookups. One session id reused behind a mutex, re-login only on 401 with backoff (10 s limit), logout on shutdown, results cached 30 s |
| `ntfy` | ntfy (self-hosted or ntfy.sh with a token) | Phone alerts, with a small in-memory queue that retries for about 10 minutes. Important alerts go first and are dropped last. A wake is told at most once in 10 minutes. Bodies are generic (no IPs or usernames) |
| `services` | `systemctl` (polkit rule allows exactly these units and verbs) | Mail MCP start/stop/restart; tunnel units for the kill switch and the stream |
| `system` | `/proc`, `/sys`, `vcgencmd`, `journalctl -k` | Pi CPU temperature and load, memory, disk, throttling and under-voltage, power estimate, SD writes, SD errors, clock sync |
| `heartbeat` | Optional dead-man URL (for example healthchecks.io) | A ping every 5 minutes, so the owner hears when the Pi itself is down |

LibreHardwareMonitor and Sunshine only speak plain HTTP, so anyone on the home network could read that password or fake
the answers. Use the PC's Tailscale address. `check-config` and the start-up log point out any other.

PC state machine (issue 10): `asleep → waking` on wake; `waking → awake` when Sunshine or LHM answers; `waking →
asleep` plus the alert "The PC didn't wake" after 180 s; `awake → asleep` after 3 failed probes 30 s apart. Watts:
awake with LHM = (CPU + GPU package power + `ATHENA_PC_BASELINE_WATTS`) / `ATHENA_PC_PSU_EFFICIENCY`, marked as an
estimate; awake without LHM = `null` (unknown, never 0); asleep = `ATHENA_PC_STANDBY_WATTS` (default 0, per issue 8).
If Sunshine answers and LHM doesn't, Watchdog says LHM is down.

Router traffic (the "Coming in" line) needs the router, and the bible's no-UPnP stance rules that out for now, so it is
`null`.

## 9. History and graph tools

- A sampler reads the PC and the Pi every 10 s and writes one row per 15 minutes (averages, peaks, temperatures,
  awake share, sample count). Writes pause while the clock is not synced. Rows older than 2 years are deleted.
- `GET /api/history?from&to` returns columnar quarter-hour data `{start, stepMs, pcW[], piW[], pcAwake[], pcCpuC[],
  pcGpuC[], piCpuC[]}`, `null` for missing readings, the running quarter from memory. Max range 2 years + 1 day.
- `GET /api/history/summary?from&to` is the server-side analysis: energy per device, cost at the saved price, average,
  peak and when, awake hours, temperature averages and peaks, change against the previous equal period, and unusual
  days (over 2 standard deviations above the 30 days before). Day boundaries use `ATHENA_TIMEZONE` with java.time,
  so DST days are 23 or 25 hours.
- `GET /api/history.csv?from&to` for one-off analysis in a spreadsheet.
- `GET /metrics` in Prometheus text format for Grafana or Prometheus (issue 14), on the PRIVATE listener only, behind
  `Authorization: Bearer $ATHENA_METRICS_TOKEN`. Off when no token is set. Run the time-series database off the SD card.

## 10. Watchdog

Rules run every 30 s, each in its own try with a timeout. A live condition must hold for 2 ticks before it alerts.
Live alerts (Pi-hole paused or down, Mail MCP stopped, Pi hot or throttled or under-voltage, disk 85 % full, SD worn
or read-only, LHM down while the PC is up, clock not synced, a connector down, no backup for 48 h when backups are set
up, the kill switch engaged but the tunnel still up, the PC not checked for 5 minutes, the firewall rules gone, keys that could be swapped out) resolve themselves and can't be
dismissed. Event alerts (unfamiliar sign-in, password used with a wrong factor, sign-in blocked, session replay,
crypto downgraded, the PC didn't wake, a stream started without a launch) stay until dismissed (at most 500, the
oldest go first). Closed alerts are deleted after 90 days. New critical alerts, wakes, OUTSIDE sign-ins and stream
starts go to the phone. Disk and database failures are checked in memory and sent to the phone directly, so they still
arrive when the database can't be written.

## 11. Remote desktop (issue 25 gate)

Off by default. The stream gets its own tunnel unit (`ATHENA_STREAM_TUNNEL_UNIT`, for example
`cloudflared-stream.service`), stopped by default, so the gate is real: the stream is not reachable from the internet
until a launch opens it. Behind Cloudflare, a launch also asks the stream's own address for its page without signing in,
and opens nothing unless Access answers with the redirect to the owner's team sign-in page.

`POST /api/remote/launch` works only when all of these hold (each is reported by `GET /api/remote`):

1. `ATHENA_REMOTE_ENABLED=true` and `ATHENA_REMOTE_CHECKLIST_ACK=25` (the owner confirms issue 25's manual items).
2. The stream URL is `https`.
3. If the stream URL goes through Cloudflare, the stream tunnel unit is configured (so it can be closed) and Access
   is enforced here.
4. The session is elevated with a second factor (not the master password), and Lockdown and the kill switch are off.
5. The phone notifier is set up and accepted the "remote desktop started" alert (a 2xx) before the URL is returned.

Launch wakes the PC if needed, starts the stream tunnel unit, records the start and returns the stream URL. `POST
/api/remote/stop`, Lockdown on, the kill switch and 10 minutes without a running stream stop the tunnel unit, and so
does the end of its 4 hours (`ATHENA_REMOTE_MAX_HOURS`), whatever the PC says about a stream. Watchdog polls Sunshine:
every detected stream start notifies the phone, and a start with no launch in the 2 minutes before is a critical
alert. Over Tailscale the stream is reachable without Athena (Tailscale ACLs decide), and the status endpoint says so.
Athena does not proxy the video. moonlight-web-stream keeps its own login, and a Windows firewall rule allows its port
only from the Pi and the tailnet.

## 12. Audit log

Every security event is a row with a sequence id. Each row stores the SHA-256 of the previous row (`prev_hash` is
unique, so two writers can't fork the chain silently), appended inside `BEGIN IMMEDIATE`. Every hour and at shutdown
the head is signed (`crypto.signature`) with a key stored encrypted at rest. Daily, the head (sequence and hash) is
sent to the phone as an off-Pi anchor (`<entry>:<sha256>`), after the whole log was checked (one that doesn't add up is
never signed and raises a critical alert), and every backup carries it too: an intruder who rewrites history can re-sign
it with the Pi's key, but can't change anchors that already left the Pi. `athena-admin audit verify` checks the
chain, the signatures and an anchor you give it. Repeated sign-in failures from one IP are coalesced (at most one row
per IP per minute, with a count). Passwords, codes, tokens and cookies are never logged.

## 13. Backups

`athena-admin backup` (run daily by `athena-backup.timer` as the athena user) snapshots the database with
`VACUUM INTO` into a private tmpfs directory (`/run/athena`, removed in a `finally` and at start-up), checks it with
`PRAGMA quick_check`, then encrypts it to a recipient public key whose private half never touches the Pi
(`athena-admin backup keygen`, run on another machine).

Format v1: a header (magic, version, KEM id, recipient key id, ephemeral X25519 public key, ML-KEM ciphertext, audit
anchor) used as AAD; key = HKDF-SHA-256 over both shared secrets, the ciphertexts and both public keys (the X-Wing
style combiner); body = AES-256-GCM in 64 KiB chunks with counter nonces and a final-chunk flag (so truncation and
reordering are caught); trailer = the Pi's hybrid signature over the header and the ciphertext digest.
**A backup alone is not enough to restore Athena.** `ATHENA_SECRET_KEY` isn't in it, and without that key nobody can
sign in and the vault can't be opened. Keep a copy of the key file off the Pi. The database holds a check value of the
key, and Athena refuses to run with another one. After restoring an older backup, sign everyone out
(`athena-admin user sign-out`) and make new recovery codes: sign-outs and used codes since then are undone.

`athena-admin backup decrypt` checks the signature and the floor before writing anything, and gives the
file its real name only after every chunk was authentic. Only `--signer` proves who made it. The signer changes with
`crypto.signature`. Watchdog warns when the newest backup is older than 48 hours. A lock file in the data directory
keeps two backups apart.

## 14. HTTP hardening

- Headers on every response: CSP (scripts by SHA-256 hash, computed at start-up from the served HTML; `frame-src` only
  lists the stream origin when remote desktop is on), `frame-ancestors 'none'`, `nosniff`, `no-referrer`,
  `Permissions-Policy`, COOP and CORP `same-origin`, HSTS. `Cache-Control: no-store` on everything that isn't a public
  file.
- A request that isn't complete after 3 minutes is ended.
- Bodies over 16 KiB are refused; chunked unsafe requests too. JSON is strict (unknown fields refused).
- Errors are `{"error": {"code", "message", "requestId"}}`. A database that can't be written gives
  `503 storage_unavailable` (fail closed). Stack traces stay in the log.
- The front end is served by the back end. Files under `app/` and `assets/pi5-model.json` need a session. Today the
  whole dashboard is still in `index.html`, so view-source shows it before sign-in until the page is split into a
  public shell and a gated app bundle (see `backend/README.md`).

## 15. Secrets and the database file

Secrets come from systemd credentials (the whole folder `/etc/athena/credentials` with one `LoadCredential=`, read
from `$CREDENTIALS_DIRECTORY`) or the environment. The services and `athena-ctl` load the same folder, and
`athena-admin` does without the connectors' passwords. None of them may be swapped out (`MemorySwapMax=0`, which needs the kernel's memory controller; Watchdog says so if memory can still reach a disk). The
repository holds only `deploy/athena.env.example` with placeholders, and start-up refuses the placeholder values,
short keys and non-random keys. `ATHENA_SECRET_KEY` is the root key: HKDF derives the peppers and the at-rest key.
Child processes never inherit the environment. The data directory is 0700 and files are created 0600.

A stolen SD card has both the database and the key file on it. Two things still protect the owner: the vault (keyed
by the master password, which is not on the card) and, recommended, an encrypted data partition (LUKS) unlocked with
a key that is not on the card. See `deploy/README.md`.

Start-up runs `PRAGMA quick_check` and refuses a corrupt database. In production a missing database is not
silently re-created (that would reset Lockdown, blocks and the audit chain): `athena-admin init` creates it.

## 16. Clock

The Pi 5 has a real-time clock but needs its battery (fit one). Athena reads
`/run/systemd/timesync/synchronized`. While the clock isn't synced, Watchdog says so, metric rows are not written and
the sign-in error log says the clock may be wrong. A TOTP last-used step more than 2 steps in the future (from a clock
that ran ahead) is reset. Audit order is the sequence id, not the time.

## 17. API

All JSON. "Session" means signed in; "CSRF" means unsafe requests need the token; "Lockdown" says what happens while it
is on; "Elevated" needs a fresh step-up.

| Method and path | Access | Notes |
|---|---|---|
| `GET /healthz` | public | `{"status":"ok"}` only |
| `GET /readyz` | PRIVATE, loopback | database check |
| `POST /api/auth/login` | public, rate-limited | step 1 |
| `POST /api/auth/login/totp`, `/passkey`, `/recovery`, `/master` | pre-auth cookie | steps 2 and 3 |
| `POST /api/auth/logout` | session | allowed in Lockdown |
| `GET /api/session` | session | user, csrfToken, siteName, theme, lockdown, killSwitch, factors, elevatedUntil, remoteEnabled |
| `POST /api/auth/step-up` | session | TOTP or passkey; `POST /api/auth/step-up/passkey/options` first for a passkey |
| `GET /api/state` | session | the polled dashboard state (redacted in Lockdown) |
| `GET /api/sessions` | session | device list (names and places only in Lockdown) |
| `GET /api/account` | session, elevated, not in Lockdown | factors and recovery codes left |
| `DELETE /api/sessions/{id}`, `POST /api/sessions/sign-out-others` | session, CSRF, not in Lockdown | own sessions only |
| `POST /api/lockdown` | session, CSRF | turn on |
| `POST /api/lockdown/off` | session, CSRF | `{masterPassword}`, unlocks the vault key |
| `POST /api/killswitch` | session, CSRF | allowed in Lockdown |
| `POST /api/killswitch/release` | session, CSRF, elevated, PRIVATE | `{masterPassword}` |
| `POST /api/pc/wake` | session, CSRF, not in Lockdown, 3/min | returns the new state |
| `GET /api/pc` | session | state, watts, temps, address (redacted) |
| `PUT /api/pihole/blocking` | session, CSRF, not in Lockdown | `{enabled, durationSeconds?}` |
| `GET /api/network` | session | Pi-hole status and 24 h series |
| `POST /api/services/{id}/{start|stop|restart}` | session, CSRF, not in Lockdown | allowlisted ids only |
| `GET /api/system`, `GET /api/sd` | session | Pi health, SD wear |
| `PUT /api/sd/endurance`, `POST /api/sd/reset`, `POST /api/sd/reset/undo` | session, CSRF, not in Lockdown | undo within 5 minutes, enforced here |
| `GET /api/settings`, `PATCH /api/settings` | session (+CSRF, not in Lockdown) | siteName (1 to 32 characters), theme, pricePerKwh |
| `GET /api/alerts`, `POST /api/alerts/{id}/dismiss` | session (+CSRF) | event alerts only can be dismissed |
| `GET /api/history`, `/api/history/summary`, `/api/history.csv` | session | 423 in Lockdown |
| `GET /api/connectors` | session | status of every connector |
| `GET /api/security/status` | session | crypto, transport, MFA, Access, Argon2 parameters |
| `PUT /api/security/crypto` | session, CSRF, elevated, not in Lockdown | `{kem?, signature?, masterPassword}`; 409 `backup_key_too_weak` if the backup key on the Pi is weaker than the new `kem` |
| `GET /api/account/passkeys`, `POST .../options`, `POST /api/account/passkeys`, `DELETE .../{id}` | session, CSRF, elevated, not in Lockdown | the last passkey can't be removed under the passkey policies |
| `POST /api/account/password`, `POST /api/account/recovery-codes`, `POST /api/account/totp` | session, CSRF, elevated, not in Lockdown | sign out other sessions |
| `GET /api/remote`, `POST /api/remote/launch`, `POST /api/remote/stop` | session (+CSRF, elevated for launch) | see §11 |
| `GET/POST/PUT/DELETE /api/vault...` | session, CSRF, elevated, not in Lockdown | see §6 |
| `GET /api/audit?before&limit` | session | newest first, redacted in Lockdown |
| `GET /metrics` | PRIVATE, bearer token | Prometheus |
