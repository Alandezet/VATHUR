# VATHUR

Encrypted group chat in **one HTML file**. No server, no install, no accounts.
Open `vathur.html` in a browser (from a file or any static host) and go.

Messages travel through a public [ntfy](https://ntfy.sh) relay, but the relay only ever sees opaque ciphertext.

## How it works

- **Room secret.** Creating a room generates a random 256-bit secret. The invite code *is* that secret. Share it over a channel you already trust (in person, Signal), never in the room.
- **Topic + keys.** HKDF-SHA256 derives the ntfy topic name and, for every 5-minute epoch, a fresh AES-256-GCM key from the room secret. Keys are never derived from the clock alone.
- **Signed envelopes.** Every message is signed with the sender's Ed25519 key over `topic | epoch | nonce | ciphertext | pubkey`. The topic, epoch and sender key are also bound into the AES-GCM associated data, so messages can't be moved between rooms or re-attributed.
- **Hidden metadata.** Username and timestamp are inside the encrypted body. Plaintext is padded to 128-byte blocks. The relay sees only a topic, a size bucket and a time.
- **Replay/stale protection.** Messages outside a ~16h window or stamped in the future are dropped, and duplicates are ignored.
- **Vault.** Your identity key, rooms and pins are stored in `localStorage` encrypted with AES-256-GCM under a key from your passphrase (PBKDF2-SHA256, 600k iterations). Export an encrypted backup from Settings.
- **Images.** Tap 📷 to send a picture. It is shrunk and re-encoded as JPEG on your device (this removes EXIF data such as GPS location), encrypted with a fresh AES-256-GCM key, and uploaded to the relay as an ntfy attachment. The key travels inside a normal encrypted, signed chat message. Everyone in the room first sees a "sending an image…" notice with a progress bar until the file is ready. Each image shows a warning that the relay deletes it within 3 hours (ntfy.sh default), with a countdown and a **Download** button. Only JPEG/PNG/WebP are displayed (checked by file signature, never SVG), downloads must come from your own relay, and the file is bound to its room and id so it can't be swapped. Limit: 2 MB after compression.
- **Unstable connections.** A sent message appears immediately as "⏳ sending…" and is retried automatically with growing delays (up to 10 minutes, and again when the browser comes back online). Unsent messages are kept encrypted in your vault, so they survive a reload and go out when the network returns. Retries can't cause duplicates (every message has a unique nonce and receivers drop repeats). Images are encrypted, cut into 128 KB parts and uploaded one at a time, each part retrying on its own; receivers download part by part with retries too, and see "part 2 of 5" progress. All requests have timeouts so a dead connection can't hang the app. If it still fails, tap **Relay → Test connection** to see whether the server is reachable and whether sending works.
- **Relay inspector.** The **Relay** button in a room shows the ntfy server and the room's topic, with copy / open-in-ntfy / curl shortcuts, plus the raw envelopes the relay is holding and a live check that none of them contain a username or message text in the clear. It never shows keys or the room secret. Use it to confirm for yourself what an observer sees (only `v,e,n,c,p,s` with random-looking base64).
- **Verification.** Tap a name to see the sender's fingerprint, compare it out-of-band, and mark them verified. Callsigns are pinned per room on first sight and flagged if the key changes.
- **Verified membership (new rooms are "v2").** The invite no longer grants anything by itself: it only lets someone *knock* on a separate gate topic. Their request shows up in **Members** with a big fingerprint — you compare it out-of-band (in person, Signal) and tick a checkbox before **Approve** unlocks. Approving wraps the room's group key to the joiner's key-encryption key and posts a signed, hash-chained roster update; nobody can read or post without first being on the roster. Roles: owner, admin, member (admins can approve joins and ban plain members; only the owner changes roles or bans admins; nobody can ban the owner). **Ban** issues a fresh group key wrapped to every remaining member and bumps the membership epoch — the banned identity can't read anything sent afterwards, can't rejoin (their key is in the signed bans list), can't inject and can't impersonate. Every room also has an offline **recovery code** (Settings → Recover room ownership, exported from Members) that replaces a lost owner device and rotates the key. Legacy rooms created before this feature keep working as before (see the note in Members).

## Threat model (honest version)

Protects against: the relay operator and network observers reading messages; outsiders without the invite code reading or posting; forged, tampered, replayed or cross-room messages.

Does **not** provide:
- **Forward secrecy.** Anyone who gets the room secret can decrypt everything captured, past and future. Rotate by making a new room if an invite leaks.
- **Per-member revocation on legacy (v1) rooms.** Everyone with the code shares one secret; removing someone means starting a new room. On v2 rooms a ban rotates the group key, so the banned member loses access to everything *from the ban onwards* — but they keep the keys (and messages) they already had, and there is still no forward secrecy for the room secret itself.
- **Metadata privacy.** The relay sees your IP and message timing. Use a VPN/Tor and/or self-host ntfy (Settings → server) if that matters.
- **Protection from a compromised device or a modified copy of this file.** Verify the file hash below before trusting a copy someone sent you.
- **Hard guarantees on identity.** A new member's key is trusted on first sight until you verify the fingerprint.
- **Audited code.** It uses the browser's Web Crypto only, but this project has not had an independent review.

## ntfy.sh blocks publishing from web pages (and the fix: relay.py)

Since about 17 Dec 2026 ntfy.sh rejects every publish that comes from a web page on another website (HTTP 403, any method, with or without a token; local HTML files count too). Reading still works, so the live stream is fine but sending fails with "Failed to fetch". See the ntfy docs, "Publishing from a website". A web page can't start programs or listen on a port, so the fix has to run outside the browser.

**Use `relay.py`** (Python 3, standard library only, works in Termux):

```
python3 relay.py
```
then open **http://127.0.0.1:8787/** in your browser. relay.py serves `vathur.html` itself and publishes for it, so there is nothing to configure. It sees only ciphertext, listens on 127.0.0.1 only, forwards only `vathur-<32 hex>` topics, and sends no Origin/Referer to ntfy.

If you prefer to open `vathur.html` as a file, run `relay.py` and put `http://127.0.0.1:8787` into **Settings → Publish helper**. Own ntfy server? Leave the helper blank; self-hosted ntfy has no such block (`python3 relay.py --upstream https://your.server` works too).

Images are uploaded the same way. ntfy.sh limits: 250 messages/day, 2 MB per file, 20 MB of uploads per visitor. **Relay → Test connection** checks read side, helper and a real send.

## Membership statements and relay limits (no relay.py changes)

Everything the membership feature publishes rides the **existing** `vathur-<32 hex>` topics — there is no relay change, no topic rotation in this version:

- **Two topics per room.** The normal room topic carries chat plus signed statements (approvals, roster updates, rekeys, key requests). A second topic derived from the same secret (`HKDF … 'vathur/v1/gate'`) is the join queue: knock requests go there, and every rostered client listens to it. Both look like ordinary `vathur-<32hex>` topics to the relay.
- **ntfy's 4 KB message cap.** Statements are capped at 2000 payload bytes per message; anything larger is split into numbered parts (`gch` in the clear, `mch` inside a sealed message) and reassembled by receivers. The envelope stays under ntfy's 4 KB limit. Approval grants chunk once rosters grow past a few members (this is normal, not an error).
- **Availability / DoS, honestly.** Anyone who knows a topic can flood it with junk; receivers ignore anything that fails a signature or roster check, and join requests are deduplicated per applicant, but the relay's bandwidth and ntfy's rate limits (e.g. 250 messages/day on ntfy.sh) still apply — a noisy topic costs real quota. The gate listener reconnects with backoff (15 → 30 → 60 → 120 s) instead of hammering; join knocks and key requests are re-sent at most once a minute. Membership statements never carry your callsign in the clear (the relay only sees keys and sizes), and there is no forwarding between rooms.

## Android app

The same `vathur.html` also ships as an Android APK, packaged with [Capacitor 6](https://capacitorjs.com) — the project lives in [`android-app/`](android-app/). The APK does **not** need `relay.py`: publishing goes through Android's native HTTP stack (`CapacitorHttp` + a small `VathurNative` plugin), which sends no `Origin` header, so ntfy.sh's block on browser-origin publishing does not apply. Reading still uses the live stream in the WebView, exactly like the web build (with a 3-second JSON polling fallback if the stream keeps failing).

### Build locally

Requires Node 20+ and, for the APK itself, JDK 17 + the Android SDK.

```sh
npm ci                                  # installs Capacitor + Playwright (lockfile committed)
npm run sync                            # copies vathur.html -> android-app/www/index.html
npm run cap:sync                     # = cap sync android: copies web assets + plugins into the Android project
cd android && ./gradlew assembleDebug
# -> android/app/build/outputs/apk/debug/app-debug.apk
```

`android-app/www/` and the copied assets under `android-app/android/` are generated — never edit them by hand; `npm run sync` + `npm run cap:sync` regenerate them from `vathur.html`.

### GitHub Actions

`.github/workflows/android.yml` runs on every push to `main` and on manual dispatch (Actions → Android → Run workflow):

- **Tests** — `npm test` (crypto, networking, report redaction), the Playwright e2e test and the responsive layout checks; the viewport screenshots are uploaded as the `responsive-screenshots` artifact.
- **Build debug APK** — `npm ci`, `npm run sync`, `npm run cap:sync`, `./gradlew assembleDebug`; the APK is uploaded as the **`app-debug`** artifact (`app-debug.apk`).
- **Build signed release APK** — only runs when all four repository secrets are present: `KEYSTORE_BASE64` (base64 of the keystore), `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`. The keystore is decoded into the build directory at build time and is never committed; without the secrets this job is skipped. The signed APK is uploaded as the **`app-release`** artifact.

### Install

Download `app-debug.apk` from the latest GitHub Actions run (Artifacts), copy it to the phone and open it. Android will ask you to allow your browser or file manager to **install unknown apps** — allow it once, then install. The app name is **VATHUR**, package `app.vathur.messenger`, min Android 7.0.

In the APK the **Publish helper** setting is hidden with a note ("not needed in the app") because the app publishes directly. Everything else — vault, rooms, images, Relay inspector — works as in the web build. The vault lives in app-private storage with `android:allowBackup="false"` (not included in Android backups) and `android:usesCleartextTraffic="false"` (https only); screenshots of the app are blocked with `FLAG_SECURE`.

### Honest notes

- ntfy.sh can change its rules again. If publishing from the app ever starts failing, **Relay → Test connection** will tell you; the app shows the HTTP status instead of guessing.
- The relay still sees your IP address, when you send, and roughly how big each message is (same as the web build). Use a VPN/Tor or self-host ntfy if that matters.
- No forward secrecy: anyone with the room secret can read everything captured, past and future.
- This code has not been audited — the web build's warnings apply to the APK too.

## Tests

```
node tests/crypto.test.mjs        # crypto + protocol, runs the exact code in vathur.html (72 checks)
node tests/net.test.mjs           # publish goes native in the app, fetch in the browser
node tests/origin.test.mjs        # the native publish path sends no Origin/Referer header
node tests/report.test.mjs        # problem-report redaction (fails on leaks) + ring-buffer caps
npm i playwright && node tests/e2e.cjs     # two/four-client browser test against a mock relay
node tests/responsive.cjs         # viewport layout checks (320..1280 px) + screenshots
# or everything: npm test && npm run e2e && npm run responsive
```

## Requirements

A recent Chrome, Firefox or Safari (Ed25519 in Web Crypto). Works on Android/iOS browsers too.

## Legacy

The original Flask/Termux prototype lives in [`legacy/`](legacy/). It has known cryptographic weaknesses (clock-derived message keys, unauthenticated server) and is kept for reference only. Do not use it for anything sensitive.
