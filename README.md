# 2027 Canada Undergraduate Application Dashboard

Multi-device static dashboard with client-side PIN encryption (`index.html` → automatic device routing).

## Structure

- `index.html` — 4-digit PIN lock screen + automatic device detection (`desktop` / `ipad` / `mobile`)
- `desktop.html` — Full desktop browser layout
- `ipad.html` — Dedicated iPad layout (2-column cards, collapsible details, touch-optimized)
- `mobile.html` — Dedicated mobile layout (bottom tab bar, compact accordion cards, tables transformed into vertical mobile cards)
- `assets/crypto.js` — Shared client-side SHA-256 CTR + HMAC-SHA256 decryption and device router
- `assets/data.enc.json` — Encrypted sanitized dashboard payload (no plaintext data stored in repository)
