(function(global) {
  'use strict';

  function sha256(bytes) {
    const K = new Uint32Array([
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ]);
    const H = new Uint32Array([
      0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
      0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    ]);
    const len = bytes.length;
    const bitLen = len * 8;
    const paddedLen = (((len + 9) + 63) >> 6) << 6;
    const buf = new Uint8Array(paddedLen);
    buf.set(bytes);
    buf[len] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);

    const W = new Uint32Array(64);
    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((W[i-15] >>> 7) | (W[i-15] << 25)) ^ ((W[i-15] >>> 18) | (W[i-15] << 14)) ^ (W[i-15] >>> 3);
        const s1 = ((W[i-2] >>> 17) | (W[i-2] << 15)) ^ ((W[i-2] >>> 19) | (W[i-2] << 13)) ^ (W[i-2] >>> 10);
        W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
      }
      let a=H[0], b=H[1], c=H[2], d=H[3], e=H[4], f=H[5], g=H[6], h=H[7];
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;
      H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;
    }
    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) ov.setUint32(i * 4, H[i], false);
    return out;
  }

  function concatBytes() {
    let total = 0;
    for (let i = 0; i < arguments.length; i++) total += arguments[i].length;
    const out = new Uint8Array(total);
    let pos = 0;
    for (let i = 0; i < arguments.length; i++) {
      out.set(arguments[i], pos);
      pos += arguments[i].length;
    }
    return out;
  }

  function hmacSha256(key, data) {
    const blockSize = 64;
    let k = key.length > blockSize ? sha256(key) : key;
    const ipad = new Uint8Array(blockSize);
    const opad = new Uint8Array(blockSize);
    ipad.fill(0x36);
    opad.fill(0x5c);
    for (let i = 0; i < k.length; i++) {
      ipad[i] ^= k[i];
      opad[i] ^= k[i];
    }
    return sha256(concatBytes(opad, sha256(concatBytes(ipad, data))));
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function utf8Bytes(str) {
    return new TextEncoder().encode(str);
  }

  function deriveKeys(password, salt, iters) {
    const pw = utf8Bytes(password);
    const colon = utf8Bytes(':');
    let h = sha256(concatBytes(salt, colon, pw));
    for (let i = 1; i < iters; i++) {
      h = sha256(concatBytes(h, salt));
    }
    return {
      encKey: sha256(concatBytes(h, utf8Bytes(':enc'))),
      macKey: sha256(concatBytes(h, utf8Bytes(':mac')))
    };
  }

  function decryptBundle(bundle, password) {
    const salt = b64ToBytes(bundle.salt);
    const nonce = b64ToBytes(bundle.nonce);
    const tag = b64ToBytes(bundle.tag);
    const ct = b64ToBytes(bundle.ct);
    const { encKey, macKey } = deriveKeys(password, salt, bundle.iters);
    const expected = hmacSha256(macKey, concatBytes(salt, nonce, ct));
    let diff = 0;
    for (let i = 0; i < 32; i++) diff |= (expected[i] ^ tag[i]);
    if (diff !== 0) return null;

    const out = new Uint8Array(ct.length);
    const ctr = new Uint8Array(4);
    const ctrView = new DataView(ctr.buffer);
    let blockIdx = 0;
    for (let pos = 0; pos < ct.length; pos += 32) {
      ctrView.setUint32(0, blockIdx++, false);
      const ks = sha256(concatBytes(encKey, nonce, ctr));
      const end = Math.min(32, ct.length - pos);
      for (let i = 0; i < end; i++) out[pos + i] = ct[pos + i] ^ ks[i];
    }
    return JSON.parse(new TextDecoder().decode(out));
  }

  function detectDeviceView() {
    const ua = navigator.userAgent || '';
    const width = window.innerWidth || screen.width || 1200;
    const maxTouch = navigator.maxTouchPoints || 0;
    const isIPad = /iPad/i.test(ua) || (/Macintosh/i.test(ua) && maxTouch > 1);
    const isPhone = /iPhone|iPod|Android.*Mobile|Windows Phone|Mobile Safari|HarmonyOS.*Phone/i.test(ua);
    const isAndroidTablet = /Android/i.test(ua) && !/Mobile/i.test(ua);

    if (isPhone || width < 680) return 'mobile';
    if (isIPad || isAndroidTablet || (maxTouch > 1 && width <= 1200)) return 'ipad';
    return 'desktop';
  }

  function getSavedPin() {
    try { return sessionStorage.getItem('ca_board_pin') || ''; } catch (e) { return ''; }
  }

  function setSavedPin(pin) {
    try { sessionStorage.setItem('ca_board_pin', pin); } catch (e) {}
  }

  function lockDashboard() {
    try {
      sessionStorage.removeItem('ca_board_pin');
      sessionStorage.removeItem('ca_board_view');
    } catch (e) {}
    window.location.replace('./index.html');
  }

  function switchDeviceView(view) {
    try { sessionStorage.setItem('ca_board_view', view); } catch (e) {}
    const map = { desktop: './desktop.html', ipad: './ipad.html', mobile: './mobile.html' };
    window.location.href = map[view] || './desktop.html';
  }

  async function loadDecryptedPayload(currentPage) {
    const pin = getSavedPin();
    if (!pin) {
      window.location.replace('./index.html?next=' + encodeURIComponent(currentPage));
      return null;
    }
    const resp = await fetch('./assets/data.enc.json', { cache: 'no-cache' });
    if (!resp.ok) throw new Error('无法加载加密数据文件');
    const bundle = await resp.json();
    const payload = decryptBundle(bundle, pin);
    if (!payload) {
      lockDashboard();
      return null;
    }
    return payload;
  }

  global.BoardAuth = {
    decryptBundle,
    detectDeviceView,
    getSavedPin,
    setSavedPin,
    lockDashboard,
    switchDeviceView,
    loadDecryptedPayload
  };
  global.lockDashboard = lockDashboard;
  global.switchDeviceView = switchDeviceView;
})(window);
