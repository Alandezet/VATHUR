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

## Threat model (honest version)

Protects against: the relay operator and network observers reading messages; outsiders without the invite code reading or posting; forged, tampered, replayed or cross-room messages.

Does **not** provide:
- **Forward secrecy.** Anyone who gets the room secret can decrypt everything captured, past and future. Rotate by making a new room if an invite leaks.
- **Per-member revocation.** Everyone with the code shares one secret. Removing someone means starting a new room.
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

## Tests

```
node tests/crypto.test.mjs        # crypto + protocol, runs the exact code in vathur.html
npm i playwright && node tests/e2e.cjs   # two/four-client browser test against a mock relay
```

## Requirements

A recent Chrome, Firefox or Safari (Ed25519 in Web Crypto). Works on Android/iOS browsers too.

## Legacy

The original Flask/Termux prototype lives in [`legacy/`](legacy/). It has known cryptographic weaknesses (clock-derived message keys, unauthenticated server) and is kept for reference only. Do not use it for anything sensitive.
