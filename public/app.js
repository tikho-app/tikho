'use strict';
// Tikho by SIERRASIX – Client
//
// Protokoll v5
//  1. Der QR-Code trägt ein 256-Bit-Geheimnis und ein Einmal-Ticket im #Fragment eines
//     Links. Browser senden das Fragment nie an den Server; frag.js entfernt es sofort.
//     Der Server lässt mit einem Ticket genau einen Beitritt zu (Einmal-Einladung). Er sieht
//     joinToken, Ticket und cred im Klartext und speichert nur deren Hashes (bei gespeicherten Chats auch auf der Festplatte);
//     danach kommt nur noch hinein, wer seinen eigenen Zugangsschlüssel (cred) kennt.
//  2. Aus Geheimnis (+ optional Passwort via PBKDF2, 600k Runden) leitet HKDF ab:
//     joinToken (der Server hält nur dessen Hash), roomId, authKey (HMAC), pairSalt.
//  3. Pro Tab eine Identität aus X25519 UND ML-KEM-1024. Beide stecken im Sicherheitscode,
//     der über Neuverbindungen gleich bleibt. Pro Handshake: neue Ephemeral-Schlüssel
//     (X25519 + ML-KEM-1024) und ein Zufalls-Nonce. Hellos sind per HMAC an Raum,
//     Absender-ID, Empfänger-Identität und Empfänger-Nonce gebunden: Wiedereinspielen
//     oder Umleiten durch den Server schlägt fehl.
//  4. Pro Paar: die kleinere Identität kapselt an den Ephemeral-Schlüssel des anderen,
//     und jede Seite kapselt an den ML-KEM-Identitätsschlüssel der anderen (gegenseitige
//     post-quantum Authentisierung). Schlüssel = HKDF(DH(eph,eph) || DH(id,id) || 3× ML-KEM)
//     über das ganze Transkript. Gebrochen nur, wenn X25519 UND ML-KEM-1024 gebrochen sind;
//     ein Mann in der Mitte fällt auch mit Quantenrechner am Sicherheitscode auf.
//     Bereit ist ein Paar erst, wenn eine Nachricht des anderen echt entschlüsselt
//     wurde (Schlüsselbestätigung).
//  5. Hybrider Double Ratchet: jede Nachricht eigener Schlüssel (Forward Secrecy);
//     bei jedem Richtungswechsel neue X25519- und ML-KEM-Schlüssel (Selbstheilen).
//     Zustand wird erst übernommen, wenn die Nachricht echt ist und der eigene
//     Folgeschritt gelungen ist.
//  6. AES-256-GCM, Header als AAD, feste Header-Grösse, Auffüllung auf 1-KB-Blöcke.

(() => {
  const subtle = crypto.subtle;
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const PAD_BLOCK = 1024;
  const MAX_SKIP = 64; // vorrätig gehaltene Schlüssel für verspätete Nachrichten
  const MAX_ADVANCE = 1000; // so weit darf eine Kette in einem Schritt vorspulen
  const EPH_TTL_MS = 60000; // Broadcast-Schlüssel nur kurz für neue Paare verwenden
  const MAX_FAILS = 10; // so viele ungültige Nachrichten am Stück, dann nur noch kurzes Vorspulen erlaubt
  const MAX_PEERS = 32;
  const SALT = enc.encode('SIERRASIX-CIPHER-v5');
  const EK_LEN = 1568; // ML-KEM-1024
  const CT_LEN = 1568;
  const ID_RE = /^[0-9a-f]{32}$/;
  // Gespeicherter Raum aus der Chat-Liste: läuft als eigene Seite im Rahmen der App (gleiche Herkunft, keine Sicherheitsgrenze).
  const EMBED = window.parent !== window;
  // Native iOS-App: Code fest eingebaut, Herkunft capacitor://localhost.
  // Server und Einladungslinks zeigen dann fest auf die App-Domain.
  const NATIVE = location.protocol === 'capacitor:';
  if (NATIVE) for (const a of document.querySelectorAll('a.terms-link')) a.href = 'https://app.tikho.app/terms.html';
  const SERVER_HOST = NATIVE ? 'app.tikho.app' : location.host;
  const SHARE_ORIGIN = NATIVE ? 'https://app.tikho.app' : location.origin;
  // In der iPhone-App gibt es keinen Browser-Tab: Starttext anpassen.
  if (NATIVE) { const sl = document.getElementById('start-lead'); if (sl) sl.textContent = 'End-to-end encrypted on this device. The server cannot read your messages. In a quick room nothing is stored, and leaving the room erases the keys.'; }
  const toParent = (m) => { if (EMBED && (state.keep || state.link)) parent.postMessage(m, location.origin); };

  // ---------- Hilfsfunktionen ----------
  const $ = (id) => document.getElementById(id);
  const b64u = {
    enc(buf) {
      const bytes = new Uint8Array(buf);
      let s = '';
      for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
      return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    },
    dec(str) {
      if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) throw new Error('b64');
      const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
      const out = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
      return out;
    },
  };
  const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
  const concat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };
  const cmp = (a, b) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  };
  const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
  const sha256 = async (b) => new Uint8Array(await subtle.digest('SHA-256', b));
  const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
  const wipe = (...arrs) => arrs.forEach((a) => a && a.fill && a.fill(0));
  const str = (v) => (typeof v === 'string' ? v : '');
  // Steuer-, Richtungs- und unsichtbare Zeichen aus Namen entfernen (keine Täuschung per Bidi).
  const cleanName = (s) => s.replace(/[\u0000-\u001f\u007f-\u009f­؜ᅟᅠ᠎​-‏‪-‮⁠-⁯ㅤ﻿]/g, '').trim().slice(0, 32);

  // Skelett eines Namens: gleich aussehende Zeichen (kyrillisch, griechisch, Akzente, 0/O, 1/l)
  // werden gleich behandelt, damit niemand mit einem Doppelgänger-Namen auftritt.
  const CONFUSABLE = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't', 'в': 'b', 'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ɡ': 'g', '0': 'o', '1': 'l', 'i': 'l', '|': 'l', 'ı': 'l' };
  const skeleton = (s) => {
    let t = s.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase();
    for (let i = 0, prev = ''; i < 4 && t !== prev; i++) { // bis nichts mehr ändert (і → i → l)
      prev = t;
      t = t.replace(/./gu, (c) => CONFUSABLE[c] || c).replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/[\s._-]/g, '');
    }
    return t;
  };
  // Lateinische Buchstaben gemischt mit anderen Buchstaben (Ꭺlice, Aʟice, Ałice): verdächtig.
  const mixedName = (s) => {
    const t = s.normalize('NFKD').replace(/\p{M}/gu, '');
    return /[A-Za-z]/.test(t) && /[^\x00-\x7f]/u.test(t.replace(/[^\p{L}]/gu, ''));
  };

  function toast(text, ms) {
    const t = $('toast');
    t.textContent = text;
    t.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { t.hidden = true; }, ms || 2600);
  }

  // ---------- Schlüssel ----------
  async function deriveRoom(secret, password) {
    let ikm = secret;
    if (password) {
      const pw = await subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
      const bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: secret, iterations: 600000 }, pw, 256);
      ikm = concat(secret, new Uint8Array(bits));
    }
    const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    if (ikm !== secret) wipe(ikm);
    const hk = (info) => subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: SALT, info: enc.encode(info) }, base, 256);
    const auth = new Uint8Array(await hk('hello-auth'));
    const room = {
      joinToken: hex(await hk('join-token')),
      roomId: hex(await hk('room-id')),
      authKey: await subtle.importKey('raw', auth, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
      pairSalt: new Uint8Array(await hk('pair-salt')),
    };
    wipe(auth);
    return room;
  }

  async function makeX() {
    const x = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
    const xPub = new Uint8Array(await subtle.exportKey('raw', x.publicKey));
    return { xPriv: x.privateKey, xPub, xB64: b64u.enc(xPub) };
  }
  // Identität pro Tab: X25519 + ML-KEM-1024. Der ML-KEM-Teil steckt im Sicherheitscode.
  // Gespeicherte Identität eines Raums (aus dem verschlüsselten Tresor der Chat-Liste).
  async function importId(s) {
    const pk = b64u.dec(s.x);
    const xPriv = await subtle.importKey('pkcs8', pk, { name: 'X25519' }, false, ['deriveBits']);
    wipe(pk);
    const xPub = b64u.dec(s.xPub);
    const qek = b64u.dec(s.qek);
    if (xPub.length !== 32 || qek.length !== EK_LEN) throw new Error('bad id');
    return { xPriv, xPub, xB64: b64u.enc(xPub), qek, qB64: b64u.enc(qek), qdk: b64u.dec(s.qdk), qh: await sha256(qek) };
  }
  async function makeId() {
    const x = await makeX();
    const q = SXPQ.kem.keygen();
    return { ...x, qek: q.publicKey, qB64: b64u.enc(q.publicKey), qdk: q.secretKey, qh: await sha256(q.publicKey) };
  }
  // X25519 + ML-KEM-1024: für Ephemeral-Schlüssel im Handshake und jeden Ratchet-Schritt
  async function makeEph() {
    const k = await makeX();
    const kem = SXPQ.kem.keygen();
    const nonce = rand(16);
    return { ...k, ek: kem.publicKey, ekB64: b64u.enc(kem.publicKey), dk: kem.secretKey, nonce, nB64: b64u.enc(nonce) };
  }

  async function x25519(priv, peerXPub) {
    const pub = await subtle.importKey('raw', peerXPub, { name: 'X25519' }, false, []);
    const bits = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));
    if (bits.every((b) => b === 0)) throw new Error('low-order point');
    return bits;
  }

  const hmacKey = (bytes) => subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);

  async function kdfRoot(rk, dh, ss) {
    const ikm = concat(dh, ss);
    const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    wipe(ikm, dh, ss);
    const out = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: rk, info: enc.encode('ratchet-v5') }, base, 512));
    const rk2 = out.slice(0, 32);
    const ckBytes = out.slice(32, 64);
    const ck = await hmacKey(ckBytes);
    wipe(out, ckBytes);
    return { rk: rk2, ck };
  }

  async function step(chain) {
    const mk = new Uint8Array(await subtle.sign('HMAC', chain.ck, new Uint8Array([1])));
    const next = new Uint8Array(await subtle.sign('HMAC', chain.ck, new Uint8Array([2])));
    chain.ck = await hmacKey(next);
    const key = await subtle.importKey('raw', mk, 'AES-GCM', false, ['encrypt', 'decrypt']);
    wipe(mk, next);
    return key;
  }

  function dropEph(k) {
    // Broadcast-Schlüssel (aktuell oder rotiert) teilen sich mehrere Paare: die löscht sweepOldEph.
    if (k && k !== state.eph && !state.oldEph.includes(k)) wipe(k.dk);
    else if (k && k !== state.eph) sweepOldEph();
  }

  // ---------- Handshake ----------
  // kemSecret/kemCt: Kapsel an den Ephemeral-Schlüssel (Forward Secrecy, post-quantum).
  // out: meine Kapsel an die ML-KEM-Identität des anderen (nur der echte Inhaber kann sie öffnen).
  // inn: seine Kapsel an meine ML-KEM-Identität (nur ich kann sie öffnen).
  async function establish(peer, kemSecret, kemCt, out, inn) {
    const me = peer.myEph;
    const iFirst = cmp(state.id.xPub, peer.x) < 0;
    const dhE = await x25519(me.xPriv, peer.ex); // Forward Secrecy
    const dhI = await x25519(state.id.xPriv, peer.x); // bindet beide Identitäten (klassisch)
    // Feste Reihenfolge: Kapsel der kleineren Identität zuerst.
    const qA = iFirst ? out : inn;
    const qB = iFirst ? inn : out;
    const ikm = concat(dhE, dhI, kemSecret, qA.ss, qB.ss);
    const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    wipe(dhE, dhI, kemSecret, out.ss, inn.ss, ikm);
    const mine = concat(state.id.xPub, state.id.qh, me.xPub, await sha256(me.ek), me.nonce);
    const theirs = concat(peer.x, peer.qh, peer.ex, await sha256(peer.eek), peer.nonce);
    const info = concat(enc.encode('pair-v5'), iFirst ? mine : theirs, iFirst ? theirs : mine,
      await sha256(kemCt), await sha256(qA.ct), await sha256(qB.ct));
    const okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: state.room.pairSalt, info }, base, 896));
    const ckA = okm.slice(0, 32);
    const ckB = okm.slice(32, 64);
    const r = {
      rk: okm.slice(64, 96),
      dhs: me,
      dhr: { x: peer.ex, xB64: b64u.enc(peer.ex), ek: peer.eek },
      kct: null,
      cks: await hmacKey(iFirst ? ckA : ckB), ns: 0, pn: 0,
      ckr: await hmacKey(iFirst ? ckB : ckA), nr: 0,
      skipped: new Map(),
    };
    // Geheimer Vergleichswert nur dieses Kanals (für den Verknüpfungscode). Ein Dritter, der sich
    // getrennt verbindet, hat einen anderen Kanal und kann ihn nicht vorausberechnen.
    peer.sas = okm.slice(96, 112);
    wipe(okm, ckA, ckB);
    if (iFirst) await sendStep(r, r); // Initiator dreht sofort weiter
    peer.r = r;

    // Sicherheitscode: pro Person ein eigener Fingerabdruck (30 Ziffern, ≈ 100 Bit) über ihre
    // klassische UND post-quantum Identität, wie bei Signal getrennt berechnet und hintereinander
    // gezeigt. Ein Angreifer müsste einen fremden, festen Fingerabdruck treffen (zweites Urbild),
    // keine beliebige Kollision zweier selbst gewählter Schlüssel.
    if (!state.id.fp) state.id.fp = await fingerprint(state.id.xPub, state.id.qh);
    peer.fp = await fingerprint(peer.x, peer.qh);
    peer.safety = iFirst ? state.id.fp + ' · ' + peer.fp : peer.fp + ' · ' + state.id.fp;
    peer.tag = peer.fp.slice(0, 11); // nur Kennzeichen neben Nachrichten, nicht zum Prüfen
  }

  // 5200 SHA-512-Runden machen die Suche nach passenden Schlüsseln teuer (wie Signal).
  async function fingerprint(x, qh) {
    const id = concat(x, qh);
    let h = concat(enc.encode('cipher-fp-v5'), id, state.room.pairSalt);
    for (let i = 0; i < 5200; i++) h = new Uint8Array(await subtle.digest('SHA-512', concat(h, id)));
    const groups = [];
    for (let i = 0; i < 6; i++) {
      const v = h.subarray(i * 5, i * 5 + 5).reduce((n, b) => n * 256 + b, 0) % 100000;
      groups.push(String(v).padStart(5, '0'));
    }
    return groups.join(' ');
  }

  // Sende-Schritt: neue Ephemeral-Schlüssel, neues X25519- und ML-KEM-Geheimnis.
  // 'src' liefert den Zustand, 'dst' bekommt das Ergebnis (für vorläufiges Rechnen).
  async function sendStep(src, dst) {
    const k = await makeEph();
    const dh = await x25519(k.xPriv, src.dhr.x);
    const { cipherText, sharedSecret } = SXPQ.kem.encapsulate(src.dhr.ek); // wirft bei ungültigem ek
    const { rk, ck } = await kdfRoot(src.rk, dh, sharedSecret);
    dst.rk = rk;
    dst.dhs = k;
    dst.kct = cipherText;
    dst.cks = ck;
    dst.pn = src.ns;
    dst.ns = 0;
  }

  function helloFields(from, d) {
    return ['hello-v5', state.room.roomId, from, str(d.x), str(d.qk), str(d.ex), str(d.eek), str(d.n), str(d.to), str(d.tn), str(d.ct), str(d.ci)].join('|');
  }

  // ---------- Nachrichten ----------
  function pad(obj) {
    const body = enc.encode(JSON.stringify(obj));
    const total = Math.ceil((body.length + 4) / PAD_BLOCK) * PAD_BLOCK;
    const out = rand(total);
    new DataView(out.buffer).setUint32(0, body.length);
    out.set(body, 4);
    return out;
  }
  function unpad(bytes) {
    const len = new DataView(bytes.buffer, bytes.byteOffset).getUint32(0);
    if (len > bytes.length - 4) throw new Error('pad');
    return JSON.parse(dec.decode(bytes.subarray(4, 4 + len)));
  }

  // Header (fest 3176 Bytes): Ratchet-X25519 | Ratchet-ML-KEM-ek | Kapsel | pn | n
  const HDR_LEN = 32 + EK_LEN + CT_LEN + 8;
  function parseHeader(h) {
    if (h.length !== HDR_LEN) throw new Error('header');
    const dv = new DataView(h.buffer, h.byteOffset);
    const rx = h.slice(0, 32);
    return {
      rx, rxB64: b64u.enc(rx),
      rek: h.slice(32, 32 + EK_LEN),
      kct: h.slice(32 + EK_LEN, 32 + EK_LEN + CT_LEN),
      pn: dv.getUint32(HDR_LEN - 8),
      n: dv.getUint32(HDR_LEN - 4),
    };
  }

  async function seal(peer, obj) {
    const r = peer.r;
    const n = r.ns;
    const chain = { ck: r.cks };
    const key = await step(chain);
    r.cks = chain.ck;
    r.ns += 1;
    // Ohne eigenen Schritt Zufall als Kapsel: alle Header sind gleich gross.
    const hdr = concat(r.dhs.xPub, r.dhs.ek, r.kct || rand(CT_LEN), u32(r.pn), u32(n));
    const iv = rand(12);
    const aad = concat(enc.encode('msg-v5'), state.id.xPub, peer.x, hdr);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, pad(obj));
    return { t: 'msg', h: b64u.enc(hdr), iv: b64u.enc(iv), ct: b64u.enc(ct) };
  }

  // Kette von 'from' bis 'until' vorspulen; die letzten MAX_SKIP Schlüssel bleiben vorrätig.
  async function skipKeys(chain, from, until, rxB64, out, limit) {
    if (until < from) return 0;
    if (until - from > limit) throw new Error('advance');
    for (let i = from; i < until; i++) {
      const k = await step(chain);
      if (until - i <= MAX_SKIP) out.push([rxB64 + ':' + i, k]);
    }
    return until - from;
  }

  function commitSkipped(r, list) {
    for (const [k, v] of list) r.skipped.set(k, v);
    while (r.skipped.size > MAX_SKIP) r.skipped.delete(r.skipped.keys().next().value);
  }

  // Liefert { m, missing }. Alles wird vorläufig berechnet und nur bei Erfolg übernommen.
  async function open(peer, d) {
    const r = peer.r;
    // Nach vielen Fälschungen am Stück: nur noch kurzes Vorspulen (billig), bis wieder eine echte Nachricht kommt.
    const limit = (peer.fails || 0) >= MAX_FAILS ? MAX_SKIP : MAX_ADVANCE;
    const hdr = b64u.dec(d.h);
    const h = parseHeader(hdr);
    const iv = b64u.dec(d.iv);
    if (iv.length !== 12) throw new Error('iv');
    const aad = concat(enc.encode('msg-v5'), peer.x, state.id.xPub, hdr);
    const ct = b64u.dec(d.ct);
    const decrypt = (key) => subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, ct);

    const skey = h.rxB64 + ':' + h.n;
    if (r.skipped.has(skey)) {
      const pt = await decrypt(r.skipped.get(skey));
      r.skipped.delete(skey);
      return { m: unpad(new Uint8Array(pt)), missing: 0, late: true };
    }

    const skipped = [];
    if (h.rxB64 === r.dhr.xB64) {
      if (h.n < r.nr) throw new Error('replay');
      const chain = { ck: r.ckr };
      const missing = await skipKeys(chain, r.nr, h.n, h.rxB64, skipped, limit);
      const pt = await decrypt(await step(chain));
      r.ckr = chain.ck;
      r.nr = h.n + 1;
      commitSkipped(r, skipped);
      return { m: unpad(new Uint8Array(pt)), missing };
    }

    // Neuer Ratchet-Schlüssel des anderen: Empfangs-Schritt, dann eigener Sende-Schritt.
    let missing = 0;
    if (r.ckr) missing += await skipKeys({ ck: r.ckr }, r.nr, h.pn, r.dhr.xB64, skipped, limit);
    const dh = await x25519(r.dhs.xPriv, h.rx);
    const ss = SXPQ.kem.decapsulate(h.kct, r.dhs.dk);
    const recv = await kdfRoot(r.rk, dh, ss);
    const chain = { ck: recv.ck };
    missing += await skipKeys(chain, 0, h.n, h.rxB64, skipped, limit);
    const t = { rk: recv.rk, dhr: { x: h.rx, xB64: h.rxB64, ek: h.rek }, ns: r.ns };
    let pt;
    try {
      pt = await decrypt(await step(chain));
      await sendStep(t, t); // ungültiger ek des anderen -> nichts wird übernommen
    } catch (e) {
      wipe(recv.rk, t.rk);
      throw e;
    }
    wipe(r.rk, recv.rk);
    dropEph(r.dhs);
    r.rk = t.rk;
    r.dhr = t.dhr;
    r.dhs = t.dhs;
    r.kct = t.kct;
    r.cks = t.cks;
    r.pn = t.pn;
    r.ns = t.ns;
    r.ckr = chain.ck;
    r.nr = h.n + 1;
    commitSkipped(r, skipped);
    peer.steps = (peer.steps || 0) + 1; // neuer X25519- + ML-KEM-Schritt (für die Sicherheitsanzeige)
    peer.rekeyAt = Date.now();
    return { m: unpad(new Uint8Array(pt)), missing };
  }

  // ---------- Zustand ----------
  const state = {
    secret: null, ticket: null, cred: null, room: null, id: null, eph: null,
    ws: null, myId: null, nick: '', peers: new Map(), closing: false, inbound: Promise.resolve(),
    usedCt: new Set(), seen: new Set(), keep: false, lastWarn: 0, connects: 0, retryMs: 2000, ephAt: 0, verified: new Set(), oldEph: [], known: new Map(), zombies: new Map(), blocked: new Set(), held: new Set(),
    // Mehrere Geräte: eigene Geräte (Identitäten dieses Chats), Geräte-Listen der anderen, Widerrufe.
    admins: new Set(), ublock: new Set(), own: new Map(), claims: new Map(), revoked: new Set(), gone: new Set(), par: new Map(), ups: new Map(), kidsDecl: new Map(), up: null, pend: [], claim: null, dev: { id: '', name: '' }, link: null,
  };

  // ---------- Start ----------
  function randomNick() {
    const words = ['Falcon', 'Fog', 'Granite', 'Echo', 'Cobalt', 'Storm', 'Lynx', 'Orbit', 'Basalt', 'Sigma'];
    return words[rand(1)[0] % words.length] + '-' + hex(rand(2)).toUpperCase();
  }

  function readFragment() {
    const frag = window.__sxFrag;
    try { delete window.__sxFrag; } catch {}
    if (!frag) return null;
    // Format: <Raumgeheimnis>.<Einmal-Ticket>, beides 32 Bytes base64url; «link.» davor verknüpft ein Gerät.
    try {
      const isLink = frag.startsWith('link.');
      const [a, b, c] = (isLink ? frag.slice(5) : frag).split('.');
      if (isLink && !/^[A-Za-z0-9_-]{43}$/.test(c || '')) return null;
      const secret = b64u.dec(a);
      const ticket = b ? b64u.dec(b) : null;
      if (secret.length !== 32 || !ticket || ticket.length !== 32) return null;
      return { secret, ticket: hex(ticket), link: isLink || undefined, commit: isLink ? c : undefined };
    } catch { return null; }
  }

  function init() {
    const invite = EMBED ? null : readFragment();
    if (!window.isSecureContext || !crypto.subtle || typeof SXPQ === 'undefined') {
      $('start').hidden = false;
      $('start-lead').textContent = 'This browser does not provide a secure context here (HTTPS, localhost or .onion required). Stopped.';
      $('start-form').hidden = true;
      return;
    }
    // Bildschirminhalt verbergen, sobald die Seite in den Hintergrund geht (App-Umschalter-Vorschau).
    document.addEventListener('visibilitychange', () => {
      document.body.classList.toggle('veiled', document.hidden);
      if (document.hidden) hideQr(); else sweepExpired();
    });
    window.addEventListener('pagehide', () => { document.body.classList.add('veiled'); hideQr(); startRec.gen = (startRec.gen || 0) + 1; stopRec(false); });
    window.addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });
    // iOS-Home-Bildschirm-App: nach dem Zurückkehren kommt nicht immer ein visibilitychange.
    // Sobald die Seite sichtbar ist und den Fokus oder eine Berührung bekommt, Sichtschutz entfernen.
    const unveil = () => { if (!document.hidden) document.body.classList.remove('veiled'); };
    for (const ev of ['focus', 'pageshow']) window.addEventListener(ev, unveil);
    document.addEventListener('pointerdown', unveil, true);
    if (EMBED) {
      document.body.classList.add('embed');
      window.addEventListener('message', onParent);
      parent.postMessage({ type: 'ready' }, location.origin);
      return;
    }
    if (window.SXHome && NATIVE && !invite) {
      // iOS: wurde die App über einen Tikho-Link geöffnet (Universal Link), das Fragment von der App holen.
      const take = window.Capacitor.nativePromise('CipherLink', 'take', {}).catch(() => ({}));
      const late = new Promise((res) => setTimeout(() => res({}), 1500));
      Promise.race([take, late]).then((r) => {
        if (r && r.frag) Object.defineProperty(window, '__sxFrag', { value: r.frag, configurable: true });
        const inv = r && r.frag ? readFragment() : null;
        window.SXHome.boot(inv, () => quickStart(inv));
      });
      return;
    }
    if (window.SXHome) { window.SXHome.boot(invite, () => quickStart(invite)); return; }
    quickStart(invite);
  }

  // Nachrichten der Chat-Liste (nur vom eigenen Elternfenster derselben Herkunft).
  function onParent(e) {
    if (e.source !== parent || e.origin !== location.origin || !e.data || typeof e.data !== 'object') return;
    const m = e.data;
    if (m.type === 'open' && !state.room && !openSaved.busy && m.spec && m.spec.link) { openSaved.busy = true; openLink(m.spec).catch(() => toParent({ type: 'link-fail', why: 'keys' })); }
    else if (m.type === 'open' && !state.room && !openSaved.busy) { openSaved.busy = true; openSaved(m.spec).catch(() => toast('Could not open this chat.')); }
    else if (m.type === 'mkticket') makeTicket(m.nonce);
    else if (m.type === 'mkgrant' && typeof m.h === 'string' && /^[0-9a-f]{64}$/.test(m.h)) makeGrant(m.nonce, m.h);
    else if (m.type === 'insets') {
      // Im Rahmen liefert der Browser keine Safe-Area: die Chat-Liste reicht sie weiter.
      const px = (n) => (Number.isFinite(n) ? Math.min(Math.max(Math.round(n), 0), 120) : 0) + 'px';
      document.documentElement.style.setProperty('--sat', px(m.top));
      document.documentElement.style.setProperty('--sab', px(m.bottom));
    }
    else if (m.type === 'pend' && Array.isArray(m.pend)) { state.pend = cleanPend(m.pend); renderPeers(); }
    else if (m.type === 'mbox-off') { state.offWanted = true; mboxOff(); } // Chat wird auf diesem Gerät gelöscht; sonst nach dem Verbinden
    else if (m.type === 'push') { state.push = typeof m.ep === 'string' && m.ep.length <= 1024 ? m.ep : null; openMbox(); }
    else if (m.type === 'hist-saved') {
      // Löschung aus dem Postfach ist gespeichert: jetzt quittieren.
      const id = onOffItems.wait && onOffItems.wait.get(m.confirm);
      const mk = onOffItems.marks && onOffItems.marks.get(m.confirm);
      if (onOffItems.marks) onOffItems.marks.delete(m.confirm);
      if (mk) mk();
      if (id) { onOffItems.wait.delete(m.confirm); offSeen.add(id); if (state.ws && state.ws.readyState === WebSocket.OPEN) state.ws.send(JSON.stringify({ type: 'mbox-ack', ids: [id] })); }
    }
    else if (m.type === 'hist-unsaved') { if (onOffItems.wait) onOffItems.wait.delete(m.confirm); if (onOffItems.marks) onOffItems.marks.delete(m.confirm); } // nicht gespeichert: nicht quittieren, die nächste Zustellung versucht es erneut
    else if (m.type === 'hist') {
      // Gemerkte Löschungen: Originale, die noch im Postfach liegen, nicht mehr anzeigen.
      if (m.hist && Array.isArray(m.hist.tombs)) for (const t of m.hist.tombs.slice(-5000)) if (typeof t === 'string' && t.length < 4100) (onMsgAction.tomb || (onMsgAction.tomb = new Set())).add(t);
      if (askHist.done) askHist.done(m.hist && Array.isArray(m.hist.items) ? m.hist : null);
    }
    else if (m.type === 'voip') { state.voip = cleanVoip(m.voip); openMbox(); }
    else if (m.type === 'away') { startRec.gen = (startRec.gen || 0) + 1; if (startRec.callLocal) { startRec.callLocal.getTracks().forEach((t) => t.stop()); startRec.callLocal = null; } if (acceptRing.cid) { acceptRing.cid = null; if (acceptRing.local) { acceptRing.local.getTracks().forEach((t) => t.stop()); acceptRing.local = null; } } stopRec(false); hideQr(); } // Chat verlassen oder gewechselt: Mikrofon sofort aus, nichts senden
    else if (m.type === 'hangup') { if (call) endCall(); } // anderswo einen Anruf angenommen
    else if (m.type === 'busy') { const r = ring; if (r) { stopRing(true); const host = state.peers.get(r.from); if (host) sendTo(host, { k: 'call', op: 'busy', cid: r.cid }); } } // anderswo im Gespräch
    else if (m.type === 'answer') { if (ring) acceptRing(false); } // in der iOS-Anrufanzeige angenommen: nur Ton, die Kamera schaltet man im Anruf selbst zu
    // iOS-App im Hintergrund: iOS friert sie ein, die Verbindung stünde aber noch eine Weile. Dann hielte
    // der Server das Gerät für anwesend und weckte es nicht (kein Klingeln, keine Mitteilung). Darum abmelden,
    // solange kein Anruf läuft; beim Zurückkommen wieder verbinden.
    else if (m.type === 'sleep') { if (!call && !ring && !state.closing && !state.asleep && state.ws) { state.asleep = true; const ws = state.ws; ws.onclose = null; try { ws.close(1000); } catch {} for (const id of [...state.peers.keys()]) dropPeer(id, true); setStatus('paused', false); } }
    else if (m.type === 'wake') { if (state.asleep && !state.closing) { state.asleep = false; state.quiet = true; connect(); } }
    else if (m.type === 'revoke' && Array.isArray(m.keys)) revokeOwn(m.keys.filter(isIdKey));
    else if (state.link && typeof m.type === 'string' && m.type.startsWith('link-')) onLinkParent(m);
    else if (m.type === 'name' && typeof m.name === 'string') { state.name = m.name; showRoomName(); }
    else if (m.type === 'mypic') { state.myPic = validPic(m.pic) ? m.pic : null; if (state.keep && !state.self) for (const p of readyPeers()) sendMyPic(p); }
    else if (m.type === 'prefill' && typeof m.text === 'string' && state.support) {
      const ta = $('text'); ta.value = m.text.slice(0, 2000); ta.dispatchEvent(new Event('input')); ta.focus();
      toast('Describe what happened, then press Send.', 5000);
    }
    else if (m.type === 'lock') panic(true);
  }

  async function openSaved(spec) {
    state.keep = true;
    state.secret = b64u.dec(spec.secret);
    state.ticket = typeof spec.ticket === 'string' && /^[0-9a-f]{64}$/.test(spec.ticket) ? spec.ticket : null;
    state.cred = spec.cred;
    state.nick = cleanName(spec.nick || '') || randomNick();
    state.name = String(spec.name || '');
    state.invited = !!spec.invited;
    state.room = await deriveRoom(state.secret, spec.password || '');
    state.vault = spec.vault && typeof spec.vault === 'object' ? { bio: !!spec.vault.bio } : { bio: false };
    state.id = await importId(spec.id);
    state.wasJoined = !!spec.joined;
    for (const v of spec.verified || []) if (typeof v === 'string') state.verified.add(v);
    // Pausierte (unbestätigte Neuverbindung) und blockierte Identitäten bleiben es über Sitzungen hinweg.
    for (const v of spec.held || []) if (typeof v === 'string') { state.held.add(v); state.verified.delete(v); }
    for (const v of spec.blocked || []) if (typeof v === 'string') { state.blocked.add(v); state.verified.delete(v); state.held.delete(v); }
    for (const [k, n] of spec.known || []) if (typeof k === 'string' && typeof n === 'string') state.known.set(k, { nick: cleanName(n) || 'Anonymous' });
    loadDevices(spec);
    // Gruppen-Admins (Identitäten). Wer den Chat angelegt hat, ist Admin; Eingeladene übernehmen die Liste.
    state.admins = new Set((Array.isArray(spec.admins) ? spec.admins : []).filter(isIdKey).slice(0, 32));
    if (!state.admins.size && !spec.invited && !spec.support && !spec.desk && !spec.self) state.admins.add(myKey());
    // Noch laufende Abstimmung über die Admin-Liste (siehe onAdm) übersteht ein Neuladen.
    state.admVotes = null; state.admPending = null;
    const av = spec.admVote;
    if (av && typeof av === 'object' && Number.isFinite(av.s) && Array.isArray(av.v)) {
      const votes = av.v.filter((x) => Array.isArray(x) && isIdKey(x[0]) && typeof x[1] === 'string' && x[1].length <= 32 * 88 && x[1].split(',').every(isIdKey)).slice(0, 64);
      if (votes.length) { state.admVotes = new Map(votes); state.admSince = Math.min(av.s, Date.now()); }
    }
    // Vorgemerkte Admin-Befehle (während der Abstimmung oder einer pausierten Neuverbindung) überstehen ein Neuladen.
    for (const x of Array.isArray(spec.admPend) ? spec.admPend.slice(0, 32) : []) {
      const c = cleanAdmCmd(x);
      if (c) (state.admPending || (state.admPending = new Map())).set(c.kind + ':' + c.k, c);
    }
    // Nach dem Aufbau (Geräteverknüpfungen geladen) auszählen, danach regelmässig: Die 24-h-Regel braucht kein neues «adm».
    setTimeout(admCheck, 1500);
    setInterval(() => { if (state.admVotes || state.admPending) admCheck(); }, 600000);
    state.kicked = spec.kicked === true;
    // Vom Nutzer blockierte Kontakte (Identitäten): nichts mehr senden, nichts mehr annehmen.
    state.ublock = new Set((Array.isArray(spec.ublock) ? spec.ublock : []).filter(isIdKey).slice(0, 64));
    state.push = typeof spec.push === 'string' && spec.push.length <= 1024 ? spec.push : null;
    state.voip = cleanVoip(spec.voip);
    // Verlauf: null = für immer, 30/7/1 = Tage, 0 = nicht speichern. Offline-Zustellung: 30 Tage oder streng 1 Tag.
    state.histKeep = [0, 1, 7, 30].includes(spec.keepDays) ? spec.keepDays : null;
    state.offDays = spec.offDays === 1 ? 1 : 30;
    state.self = spec.self === true;
    state.myPic = validPic(spec.myPic) ? spec.myPic : null;
    state.pics = new Map();
    if (spec.pics && typeof spec.pics === 'object') for (const [k, pic] of Object.entries(spec.pics)) if (validPic(pic)) state.pics.set(k, pic);
    state.support = spec.support === true; // Support-Chat: das Team tritt selbst bei, keine Einladung
    if (state.support && $('invite-btn')) $('invite-btn').hidden = true;
    if (state.offDays === 1 && $('intro-text')) $('intro-text').textContent = 'End-to-end encrypted. Strict: what you send to someone offline stays on the server 24 hours at most, and this device shows no offline message older than a day. Messages can self-destruct after reading.';
    if (histOn()) $('ttl').value = String([0, 30, 300, 3600].includes(spec.ttl) ? spec.ttl : 0);
    const hist = histOn() ? await askHist() : null;
    await initOff(spec);
    showChat(state.self ? 'saved' : !spec.fresh ? 'saved' : state.invited ? 'invited' : 'new', hist);
    if (state.self) { selfMode(); return; }
    if (spec.moveNote && typeof spec.moveNote === 'object') {
      const by = cleanName(spec.moveNote.by || '') || 'An admin', who = cleanName(spec.moveNote.who || '') || 'someone';
      system([{ b: by }, ' removed ', { b: who }, ' from the group. The group continues in a new encrypted room that the removed person cannot enter.']);
      toParent({ type: 'move-seen' });
    }
    if (state.kicked) { kickedView(); return; }
    connect();
    setInterval(() => { rotateMbox(true).catch(() => {}); }, 3600000);
  }

  function quickStart(invite) {
    if (invite && invite.link) invite = null; // Geräte-Verknüpfung braucht die Chat-Liste
    $('start').hidden = false;
    if (invite) { state.secret = invite.secret; state.ticket = invite.ticket; }
    state.cred = hex(rand(32)); // eigener Zugangsschlüssel dieses Tabs, für Neuverbindungen
    $('nick').value = randomNick();
    if (state.secret) {
      $('start-title').textContent = 'You have been invited.';
      $('start-btn').textContent = 'Enter room';
    }
    $('start-form').addEventListener('submit', onStart);
  }

  async function onStart(e) {
    e.preventDefault();
    const btn = $('start-btn');
    btn.disabled = true;
    btn.textContent = 'Generating keys …';
    try {
      state.nick = cleanName($('nick').value) || randomNick();
      const password = $('password').value;
      $('password').value = '';
      state.invited = !!state.secret;
      if (!state.secret) state.secret = rand(32);
      state.room = await deriveRoom(state.secret, password);
      try { state.id = await makeId(); } catch {
        throw new Error('This browser cannot create the keys (X25519). Please use a current Chrome, Safari or Firefox.');
      }
      showChat(state.invited ? 'invited' : 'new');
      connect();
    } catch (err) {
      btn.disabled = false;
      btn.textContent = 'Try again';
      toast(err && err.message && err.message.startsWith('This browser') ? err.message : 'Could not generate keys.');
    }
  }

  function showChat(mode, hist) {
    $('start').hidden = true;
    $('chat').hidden = false;
    showRoomName();
    if (state.keep) {
      $('back-btn').hidden = false;
      $('back-btn').addEventListener('click', () => { hideQr(); toParent({ type: 'back' }); });
      $('panic-btn').title = 'Lock Tikho at once and leave (Esc Esc). Panic deletes nothing: chats stay on this device. Erase them in Settings or with the emergency passphrase.';
    }
    $('invite-btn').addEventListener('click', showQr);
    setupCallUi();
    // Vom Nutzer geschlossen: die Chat-Liste entscheidet, ob sie zurückgeht (Code ohne Kontakt).
    const closeQr = () => { hideQr(); toParent({ type: 'qr-closed' }); };
    $('qr-close').addEventListener('click', closeQr);
    $('qr').addEventListener('click', (e) => { if (e.target === $('qr')) closeQr(); });
    $('panic-btn').addEventListener('click', () => panic());
    $('peers-btn').addEventListener('click', togglePeers);
    $('room-head').addEventListener('click', () => { if (matchMedia('(max-width: 760px)').matches) togglePeers(); });
    // Mobil: weitere Aktionen als Aktionsblatt (wie bei iOS). Auf grossen Bildschirmen stehen sie in der Kopfzeile.
    const closeMore = () => { document.body.classList.remove('more-open'); $('more-btn').setAttribute('aria-expanded', 'false'); };
    $('more-btn').addEventListener('click', (e) => {
      e.stopPropagation();
      const open = document.body.classList.toggle('more-open');
      $('more-btn').setAttribute('aria-expanded', String(open));
    });
    $('more-menu').addEventListener('click', closeMore);
    $('block-btn').addEventListener('click', () => { const k = soleContact(); if (!k) return; if (isUBlocked(k)) setBlocked(k, false); else if (confirm('Block ' + nameOf(k) + '? You will no longer get their messages or calls, and nothing you send reaches them.')) setBlocked(k, true); });
    $('report-btn').addEventListener('click', () => { const k = soleContact(); if (k) report(k, null); });
    $('more-backdrop').addEventListener('click', closeMore);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMore(); });
    $('sec-btn').addEventListener('click', showSecurity);
    $('qr-copy').addEventListener('click', async () => {
      if (!showQr.link) return;
      try {
        await navigator.clipboard.writeText(showQr.link);
        $('qr-copy').textContent = 'Copied ✓';
        toast('Link copied. Clear your clipboard after sending it.');
      } catch {
        const r = document.createRange(); r.selectNodeContents($('qr-link-text'));
        const sel = getSelection(); sel.removeAllRanges(); sel.addRange(r);
        toast('Copy the selected link.');
      }
    });
    $('qr-share').addEventListener('click', () => {
      if (showQr.link && navigator.share) navigator.share({ url: showQr.link }).catch(() => {});
    });
    $('sec-close').addEventListener('click', hideSecurity);
    $('sec').addEventListener('click', (e) => { if (e.target === $('sec')) hideSecurity(); });
    $('messages').addEventListener('click', () => { if (document.body.classList.contains('peers-open')) togglePeers(); });
    $('composer').addEventListener('submit', onSend);
    let pickOnce = false;
    $('attach-btn').addEventListener('click', () => { $('attach-sheet').hidden = false; $('msg-backdrop').hidden = false; });
    $('at-file').addEventListener('click', () => { closeSheet(); pickOnce = false; $('file-input').accept = ''; $('file-input').click(); });
    $('at-once').addEventListener('click', () => { closeSheet(); pickOnce = true; $('file-input').accept = 'image/*'; $('file-input').click(); });
    $('file-input').addEventListener('change', () => {
      const f = $('file-input').files && $('file-input').files[0];
      $('file-input').value = '';
      sendFile(f, { once: pickOnce }).catch(() => toast('Could not send this file.'));
      pickOnce = false;
    });
    // Ohne Mikrofon (Tor Browser) keine Aufnahmetaste; Sprachnachrichten anhören geht weiter
    if (!window.MediaRecorder || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) $('composer').classList.add('no-mic');
    $('mic-btn').addEventListener('click', () => { startRec().catch(() => toast('Could not start recording.')); });
    $('rec-cancel').addEventListener('click', () => stopRec(false));
    $('rec-send').addEventListener('click', () => stopRec(true));
    const hasText = () => $('composer').classList.toggle('has-text', $('text').value.trim().length > 0);
    $('text').addEventListener('input', hasText);
    $('composer').addEventListener('submit', () => setTimeout(hasText, 0));
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeViewer(); });
    bindMsgSheet();
    const ta = $('text');
    const touch = matchMedia('(pointer: coarse)').matches;
    ta.addEventListener('keydown', (e) => {
      // Eingabetaste sendet, auch auf dem Handy (Taste «Senden»). Umschalt+Eingabe gibt eine neue Zeile.
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && e.keyCode !== 229) { e.preventDefault(); $('composer').requestSubmit(); }
    });
    ta.addEventListener('input', () => { ta.style.height = 'auto'; ta.style.height = Math.min(ta.scrollHeight, 140) + 'px'; });
    let lastEsc = 0;
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (!$('qr').hidden) { hideQr(); toParent({ type: 'qr-closed' }); return; }
      if (!$('sec').hidden) { hideSecurity(); return; }
      const now = Date.now();
      if (now - lastEsc < 600) panic();
      lastEsc = now;
    });
    if (state.keep) $('ttl').addEventListener('change', () => toParent({ type: 'prefs-ttl', ttl: clampTtl(Number($('ttl').value)) }));
    // Timer-Knopf: Uhr-Symbol, rot sobald Selbstzerstörung an ist
    const ttlMark = () => $('ttl').closest('.ttl-wrap').classList.toggle('on', $('ttl').value !== '0');
    $('ttl').addEventListener('change', ttlMark);
    ttlMark.timer = setInterval(ttlMark, 1500); // Wert wird auch per Code gesetzt (Voreinstellung pro Chat)
    ttlMark();
    setInterval(sweepExpired, 1000);
    fitViewport();
    renderPeers();
    if (hist && hist.items && hist.items.length) replayHist(hist);
    if (state.self) {
      if (mode !== 'saved' || !hist || !hist.items || !hist.items.length) system(['Notes to self. Only you see them. They stay encrypted on this device and are not sent anywhere.']);
    } else if (mode === 'saved' && histOn()) {
      if (!hist || !hist.items || !hist.items.length) system(['Messages in this chat are kept encrypted on this device. Contacts who are offline get them later from an encrypted mailbox.']);
    } else if (mode === 'saved') {
      system(['Chat opened. Messages are not kept on this device. Contacts who are offline get them later from an encrypted mailbox.']);
    } else if (state.support) {
      system(['Support chat. Your request goes sealed to the Tikho team, and they join this chat here. Nobody else can enter it.']);
      if (!touch) ta.focus();
    } else if (state.invited) {
      system(['Room entered. Waiting for the others …']);
      if (!touch) ta.focus();
    } else {
      system(['Room created. Each QR code admits exactly one person and is then void.']);
      state.qrOnWelcome = true; // QR erst, wenn der Raum auf dem Server angelegt ist
      qrPending(); // bis dahin die Code-Ansicht schon zeigen, damit nicht zuerst der leere Chat aufblitzt
    }
  }

  function fitViewport() {
    const vv = window.visualViewport;
    if (!vv) return;
    const apply = () => {
      document.documentElement.style.setProperty('--vvh', vv.height + 'px');
      window.scrollTo(0, 0);
      const m = $('messages');
      m.scrollTop = m.scrollHeight;
    };
    vv.addEventListener('resize', apply);
    apply();
  }

  function togglePeers() {
    const open = !document.body.classList.contains('peers-open');
    document.body.classList.toggle('peers-open', open);
    $('peers-btn').setAttribute('aria-expanded', String(open));
  }

  // ---------- Einladung nur per QR-Code ----------
  const QR_SECONDS = 90;
  async function showQr() {
    if (document.hidden || !state.secret) return;
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN || !state.myId) { toast('Not connected yet – try again in a moment.'); return; }
    // Jedes Anzeigen erzeugt ein neues Einmal-Ticket: ein Beitritt, 10 Minuten gültig.
    const ticket = rand(32);
    const th = hex(await sha256(enc.encode('sx-ticket|' + hex(ticket))));
    state.ws.send(JSON.stringify({ type: 'invite', h: th }));
    const link = SHARE_ORIGIN + '/app/#' + b64u.enc(state.secret) + '.' + b64u.enc(ticket);
    wipe(ticket);
    showQr.link = link;
    $('qr-link-text').textContent = link;
    $('qr-copy').textContent = 'Copy link';
    $('qr-share').hidden = !navigator.share;
    const qr = qrcode(0, 'M');
    qr.addData(link);
    qr.make();
    const n = qr.getModuleCount();
    const quiet = 4;
    const canvas = $('qr-canvas');
    const px = Math.max(4, Math.floor(640 / (n + quiet * 2)));
    canvas.width = canvas.height = (n + quiet * 2) * px;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#0d0d0d';
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) {
      if (qr.isDark(r, c)) ctx.fillRect((c + quiet) * px, (r + quiet) * px, px, px);
    }
    $('qr').hidden = false;
    $('qr-close').focus();
    const end = Date.now() + QR_SECONDS * 1000;
    clearInterval(showQr.timer);
    const tick = () => {
      const left = Math.round((end - Date.now()) / 1000);
      if (left <= 0) return hideQr();
      $('qr-timer').textContent = 'Hides in ' + left + ' s';
    };
    tick();
    showQr.timer = setInterval(tick, 1000);
  }
  // Code-Ansicht ohne Code: «Preparing code …», bis der Server den Raum angelegt hat.
  function qrPending(note) {
    const canvas = $('qr-canvas');
    if (!canvas) return;
    canvas.width = canvas.height = 320;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, 320, 320);
    ctx.fillStyle = '#8a8a8f';
    ctx.font = '500 17px system-ui, sans-serif';
    ctx.textAlign = 'center';
    if (note) { ctx.fillText(note[0], 160, 152); ctx.fillText(note[1], 160, 180); }
    else ctx.fillText('Preparing code …', 160, 166);
    $('qr-link-text').textContent = '';
    $('qr-timer').textContent = '';
    $('qr').hidden = false;
  }
  function hideQr() {
    clearInterval(showQr.timer);
    state.qrOnWelcome = false;
    showQr.link = null;
    if ($('qr-link-text')) $('qr-link-text').textContent = '';
    const canvas = $('qr-canvas');
    if (!canvas) return;
    canvas.getContext('2d').clearRect(0, 0, canvas.width, canvas.height);
    canvas.width = canvas.width;
    $('qr').hidden = true;
  }

  // ---------- Verbindung ----------
  function setStatus(text, ok) {
    const s = $('status');
    s.textContent = text;
    s.classList.toggle('ok', !!ok);
    toParent({ type: 'status', ok: !!ok });
  }

  const CLOSE_TEXT = {
    4001: 'Room is full (16 participants).',
    4002: 'Too many messages in a short time.',
    4003: 'The server rejected an invalid request. Please reload the page.',
    4004: 'The server is not taking new chats from your network right now. Tikho keeps trying on its own.',
    4005: 'Joining took too long.',
    4006: 'Connection too slow.',
    4007: 'Not admitted: this invitation was already used, has expired, or the room has closed. Ask for a new QR code or link.',
    4008: 'WARNING: this session was opened a second time somewhere else (copied tab?). This copy was disconnected. If that was not you, press Panic and start a new room.',
  };

  async function connect() {
    // Pro Verbindung neuer Broadcast-Schlüssel; der alte wird gelöscht (Paare sind beim Abbruch schon weg).
    const old = state.eph;
    state.eph = await makeEph();
    state.ephAt = 0;
    if (old) wipe(old.dk);
    state.connects += 1;
    const proto = NATIVE || location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(proto + '//' + SERVER_HOST + '/ws');
    state.ws = ws;
    ws.onopen = () => {
      const j = { type: 'join', token: state.room.joinToken, cred: state.cred };
      if (state.keep) j.keep = true;
      if (state.ticket) j.ticket = state.ticket;
      ws.send(JSON.stringify(j));
    };
    ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch { return; }
      state.inbound = state.inbound.then(() => handle(msg)).catch(() => {});
    };
    ws.onclose = (ev) => {
      if (state.closing || state.ws !== ws) return;
      for (const id of [...state.peers.keys()]) dropPeer(id, true);
      let why = CLOSE_TEXT[ev.code];
      // War schon drin: der Raum ist auf dem Server weg (Neustart oder abgelaufen), nicht die Einladung.
      if (ev.code === 4007 && state.connects > 1) why = 'The room no longer exists on the server (restart or expired). Start a new room and invite again.';
      if (ev.code === 4007 && state.keep && (state.connects > 1 || state.wasJoined)) why = 'The server no longer admits this chat (it was reset or expired). Ask a participant for a new QR code: scanning it restores this chat with its contacts.';
      if (why) system([why], true);
      // Code-Ansicht wartet noch auf den Raum: dort sagen, warum, statt endlos «Preparing code …»
      if (ev.code === 4004 && !$('qr').hidden && !showQr.link) qrPending(['Server busy right now.', 'Trying again …']);
      if (ev.code === 4007 && state.keep) toParent({ type: 'refused' });
      if (state.link) { toParent({ type: 'link-fail', why: ev.code === 4007 ? 'used' : 'closed' }); state.closing = true; return; }
      if (ev.code === 4003 || ev.code === 4007 || ev.code === 4008) { setStatus('disconnected', false); return; }
      setStatus('disconnected – reconnecting …', false);
      // Server voll: mit wachsendem Abstand bis 5 Minuten, damit sich die Geräte eines Netzes nicht selbst aussperren.
      if (ev.code === 4004) state.busyMs = Math.min((state.busyMs || 7500) * 2, 300000);
      state.retryMs = ev.code === 4004 ? state.busyMs : ev.code === 4001 ? 15000 : Math.min(state.retryMs * 1.5, 15000);
      setTimeout(() => { if (!state.closing) connect(); }, state.retryMs);
    };
  }

  function relay(to, data) {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return false;
    state.ws.send(JSON.stringify({ type: 'relay', to, data }));
    return true;
  }

  async function sendHello(to, eph, target, kemCt, idCt) {
    const d = { t: 'hello', x: state.id.xB64, qk: state.id.qB64, ex: eph.xB64, eek: eph.ekB64, n: eph.nB64 };
    if (target) { d.to = target.xB64; d.tn = target.nB64; }
    if (kemCt) d.ct = b64u.enc(kemCt);
    if (idCt) d.ci = b64u.enc(idCt);
    d.mac = b64u.enc(await subtle.sign('HMAC', state.room.authKey, enc.encode(helloFields(state.myId, d))));
    relay(to, d);
  }

  async function handle(msg) {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'off') { onOffItems(msg.items).catch(() => {}); return; }
    if (msg.type === 'granted') { const w = state.grantWait; state.grantWait = null; if (w) w(msg.ok !== false); return; }
    if (msg.type === 'push-bad') { if (!state.pushBad) { state.pushBad = true; toast('Notifications are not supported in this browser.'); } return; }
    if (msg.type === 'drop-full') { if (!state.dropFullAt || Date.now() - state.dropFullAt > 60000) { state.dropFullAt = Date.now(); toast('The server mailbox is full. Someone who is away may not get this.'); } return; }
    if (msg.type === 'welcome') {
      if (typeof msg.id !== 'string' || !ID_RE.test(msg.id) || !Array.isArray(msg.peers)) return;
      state.myId = msg.id;
      openMbox();
      state.ticket = null; // Ticket ist verbraucht; ab jetzt zählt nur der eigene Zugangsschlüssel
      toParent({ type: 'joined' });
      if (state.qrOnWelcome) { state.qrOnWelcome = false; setTimeout(showQr, 0); }
      if (state.link === 'host' && !state.linkCode) { state.linkCode = true; linkCode(); }
      state.retryMs = 2000; state.busyMs = 0;
      setStatus('connected · end-to-end', true);
      if (state.connects > 1 && !state.quiet) system(['Reconnected. New session keys, safety codes unchanged.']);
      state.quiet = false;
      if (msg.peers.length) {
        await sendHello('*', state.eph);
        state.ephAt = Date.now();
        setTimeout(rotateEph, EPH_TTL_MS);
      }
      return;
    }
    if (msg.type === 'turn') { if (turnWait) turnWait(msg); return; }
    // Server hat die alte Weckkennung in allen Chats entfernt: erst jetzt dem Elternfenster melden.
    if (msg.type === 'mbox-off-ok') { if (state.offWanted) toParent({ type: 'mbox-off-done' }); return; }
    if (msg.type === 'vx-ok') { if (state.vxAsk && msg.t === state.vxAsk) { toParent({ type: 'vx-done', t: state.vxAsk }); state.vxAsk = null; } return; }
    if (msg.type === 'leave') return typeof msg.id === 'string' && dropPeer(msg.id);
    if (msg.type !== 'relay' || typeof msg.from !== 'string' || !ID_RE.test(msg.from) || !msg.data) return;
    if (msg.from === state.myId) return;
    const d = msg.data;
    if (d.t === 'hello') return onHello(msg.from, d);
    // Nachrichten laufen in der Warteschlange ihres Absenders: einer kann die anderen nicht ausbremsen.
    if (d.t === 'msg') { onMsg(msg.from, d).catch(() => {}); }
  }

  // Broadcast-Schlüssel nach kurzer Zeit ersetzen und löschen, sobald ihn kein offener Handshake mehr braucht.
  async function rotateEph() {
    if (!state.eph || !state.ephAt || Date.now() - state.ephAt < EPH_TTL_MS) return;
    state.oldEph.push(state.eph);
    state.eph = await makeEph();
    state.ephAt = 0;
    sweepOldEph();
  }
  function sweepOldEph() {
    state.oldEph = state.oldEph.filter((k) => {
      const inUse = [...state.peers.values()].some((p) => (p.r && p.r.dhs === k) || (!p.r && p.myEph === k));
      if (!inUse) wipe(k.dk);
      return inUse;
    });
  }

  function warn(text) {
    const now = Date.now();
    if (now - state.lastWarn < 20000) return; // nicht fluten lassen
    state.lastWarn = now;
    system([text], true);
  }

  async function onHello(from, d) {
    for (const k of ['x', 'qk', 'ex', 'eek', 'n', 'mac']) if (typeof d[k] !== 'string') return;
    for (const k of ['to', 'tn', 'ct', 'ci']) if (d[k] != null && typeof d[k] !== 'string') return;
    let ok = false;
    try { ok = await subtle.verify('HMAC', state.room.authKey, b64u.dec(d.mac), enc.encode(helloFields(from, d))); } catch {}
    if (!ok) { warn('An invalid join attempt was rejected.'); return; }
    const x = b64u.dec(d.x), qk = b64u.dec(d.qk), ex = b64u.dec(d.ex), eek = b64u.dec(d.eek), nonce = b64u.dec(d.n);
    if (x.length !== 32 || qk.length !== EK_LEN || ex.length !== 32 || eek.length !== EK_LEN || nonce.length !== 16) return;
    if (d.x === state.id.xB64) return;

    let peer = state.peers.get(from);
    if (d.to) {
      // Antwort an mich: muss an meine Identität und meinen Nonce gerichtet sein.
      if (d.to !== state.id.xB64) return;
      const expected = peer ? peer.myEph : state.eph;
      if (d.tn !== expected.nB64) return; // alt, wiederholt oder umgeleitet
    }
    // Gleiche Identität unter neuer Verbindung (Neuverbindung) ist erlaubt, wird aber erst nach der
    // Schlüsselbestätigung übernommen; die alte Verbindung wird dann ersetzt.
    if (peer) {
      // Identität und Ephemeral-Schlüssel eines Paares ändern sich nicht.
      if (peer.xB64 !== d.x || peer.qkB64 !== d.qk || peer.exB64 !== d.ex || peer.nB64 !== d.n || peer.eekB64 !== d.eek) return;
    } else {
      if (state.peers.size >= MAX_PEERS) return;
      const qh = await sha256(qk);
      peer = {
        id: from, x, xB64: d.x, qk, qkB64: d.qk, qh, idKey: d.x + '~' + b64u.enc(qh),
        ex, exB64: d.ex, eek, eekB64: d.eek, nonce, nB64: d.n,
        // Antwort auf meinen Broadcast, oder ich habe gerade selbst gesendet (gleichzeitiger Beitritt):
        // derselbe Broadcast-Schlüssel, damit sich kreuzende Hellos zusammenpassen. Sonst ein neuer.
        myEph: d.to || (state.ephAt && Date.now() - state.ephAt < EPH_TTL_MS) ? state.eph : await makeEph(),
        nick: null, ready: false, helloSent: !!d.to, lock: Promise.resolve(),
      };
      state.peers.set(from, peer);
    }
    if (peer.r) return; // Handshake schon gemacht

    // Kapsel aus einem Hello lesen: richtige Länge, nur einmal verwendbar.
    const takeCt = async (field) => {
      const c = b64u.dec(d[field]);
      if (c.length !== CT_LEN) return null;
      const cid = b64u.enc(await sha256(c));
      if (state.usedCt.has(cid)) return null;
      state.usedCt.add(cid);
      return c;
    };
    // Meine Kapsel an die ML-KEM-Identität des anderen: einmal pro Paar.
    const idOut = () => {
      if (!peer.qOut) { const e = SXPQ.kem.encapsulate(peer.qk); peer.qOut = { ss: e.sharedSecret, ct: e.cipherText }; }
      return peer.qOut;
    };

    if (cmp(state.id.xPub, x) < 0) {
      // Ich bin die kleinere Identität und kapsle an seinen Ephemeral-Schlüssel, sobald ich
      // seine Kapsel an meine Identität habe (nur in einer Antwort an mich).
      if (d.to && d.ci) {
        const ci = await takeCt('ci');
        if (!ci) return;
        const inn = { ss: SXPQ.kem.decapsulate(ci, state.id.qdk), ct: ci };
        const out = idOut();
        const { cipherText, sharedSecret } = SXPQ.kem.encapsulate(eek);
        await establish(peer, sharedSecret, cipherText, out, inn);
        await sendHello(from, peer.myEph, peer, cipherText, out.ct);
        peer.helloSent = true;
      } else {
        // Er kennt meine Identität noch nicht: ihm antworten, damit er an sie kapseln kann.
        if (!peer.helloSent) { peer.helloSent = true; await sendHello(from, peer.myEph, peer); }
        return;
      }
    } else if (d.ct && d.ci) {
      if (!d.to || !peer.qOut) return;
      const ct = await takeCt('ct');
      const ci = ct && await takeCt('ci');
      if (!ct || !ci) return;
      const inn = { ss: SXPQ.kem.decapsulate(ci, state.id.qdk), ct: ci };
      await establish(peer, SXPQ.kem.decapsulate(ct, peer.myEph.dk), ct, peer.qOut, inn);
    } else {
      // Ich bin die grössere Identität: an seine Identität kapseln und ihm direkt antworten.
      if (!peer.qOut) await sendHello(from, peer.myEph, peer, null, idOut().ct);
      peer.helloSent = true;
      return;
    }
    // Erste verschlüsselte Nachricht: bestätigt dem anderen den Schlüssel.
    await sendTo(peer, { k: 'hi', nick: state.nick, dev: state.dev, ph: state.myPic ? state.myPic.h : '' });
  }

  // Senden und Empfangen pro Teilnehmer strikt nacheinander: die Ratchet darf sich nicht verzweigen.
  function withLock(peer, fn) {
    const run = peer.lock.then(fn);
    peer.lock = run.catch(() => {});
    return run;
  }

  function sendTo(peer, body) {
    return withLock(peer, async () => {
      if (!peer.r) return;
      const sealed = await seal(peer, { ...body, ts: Date.now() });
      peer.tx = (peer.tx || 0) + 1;
      return relay(peer.id, sealed); // false: Verbindung inzwischen weg
    }).catch(() => false);
  }

  async function onMsg(from, d) {
    if (typeof d.h !== 'string' || typeof d.iv !== 'string' || typeof d.ct !== 'string') return;
    const peer = state.peers.get(from);
    if (!peer) { const z = state.zombies.get(from); if (z) await onZombie(from, z, d); return; }
    if (!peer.r) return;
    // Sparmodus endet 30 s nach der letzten Fälschung, damit sich eine Richtung immer erholt.
    if (peer.fails >= MAX_FAILS && Date.now() - peer.failAt > 30000) peer.fails = 0;
    let res;
    try {
      res = await withLock(peer, () => (peer.r ? open(peer, d) : null));
      peer.fails = 0;
    } catch {
      // Nicht trennen: das könnte auch der Server mit Fälschungen erzwingen. Stattdessen Sparmodus.
      peer.fails = (peer.fails || 0) + 1;
      peer.failAt = Date.now();
      warn('A message' + (peer.nick ? ' from ' + peer.nick : '') + ' could not be verified and was discarded.');
      return;
    }
    if (state.peers.get(from) !== peer) return;
    if (!res || !res.m || typeof res.m !== 'object') return;
    const m = res.m;
    peer.rx = (peer.rx || 0) + 1;

    if (state.link) { onLinkMsg(peer, m); return; }
    if (!peer.ready) {
      // Schlüsselbestätigung: der andere kennt nachweislich denselben Schlüssel.
      peer.ready = true;
      peer.devHint = devInfo(m.dev, null);
      if (m.dev && typeof m.dev === 'object' && state.own.has(peer.idKey)) state.own.set(peer.idKey, devInfo(m.dev, state.own.get(peer.idKey)));
      sweepOldEph();
      const live = [...state.peers.values()].find((p) => p !== peer && p.ready && p.idKey === peer.idKey);
      const known = state.known.get(peer.idKey);
      if (live) {
        // Dieselbe Identität ist gleichzeitig zweimal da: der Tab wurde kopiert oder gestohlen.
        // Nichts übernehmen, Prüfung zurücknehmen, beide Verbindungen warnen.
        state.verified.delete(peer.idKey);
        peer.nick = live.nick + ' (2nd connection)';
        renderPeers();
        state.blocked.add(peer.idKey);
        system(['WARNING: ', { b: live.nick }, ' is connected a second time. One of the two connections is a copy. Nothing more is sent to either. Contact the person directly and invite them again.'], true);
        sendTo(live, { k: 'dup' });
        sendTo(peer, { k: 'dup' });
      } else if (state.own.has(peer.idKey) && !state.blocked.has(peer.idKey)) {
        peer.nick = state.nick;
        state.known.delete(peer.idKey);
        if (!state.seen.has(peer.idKey)) system(['Your other device ', { b: ownName(peer.idKey) }, ' is here.']);
        state.seen.add(peer.idKey);
        renderPeers();
      } else if (known && !state.seen.has(peer.idKey)) {
        // Gespeicherter Kontakt dieses Chats, in dieser Sitzung zum ersten Mal da: Prüfung gilt weiter.
        peer.nick = known.nick;
        state.seen.add(peer.idKey);
        renderPeers();
        if (state.blocked.has(peer.idKey)) system(['WARNING: ', { b: peer.nick }, ' was blocked earlier as a possible copy. Nothing is sent to this identity. Invite the person again.'], true);
        else if (state.held.has(peer.idKey)) system([{ b: peer.nick }, ' is here. Sending is still paused from an earlier reconnection: check with the person, then confirm in the participant list.'], true);
        else system([{ b: peer.nick }, state.verified.has(peer.idKey) ? ' is here. Safety code unchanged and verified.' : ' is here. Safety code unchanged.']);
      } else if (known) {
        // Neuverbindung nach Abbruch: gleiche Identität, gleicher Name, gleicher Code.
        peer.nick = known.nick;
        const hadCheck = groupVerified(peer.idKey);
        state.verified.delete(peer.idKey);
        // War geprüft: bis zur Bestätigung nichts mehr senden (Server könnte eine Kopie untergeschoben haben).
        if (hadCheck) state.held.add(peer.idKey);
        renderPeers();
        system([{ b: peer.nick }, ' reconnected. Safety code unchanged.',
          hadCheck ? ' Sending paused: check with the person that they really reconnected, then confirm in the participant list.' : ''], hadCheck);
      } else {
        let nick = typeof m.nick === 'string' ? cleanName(m.nick) : '';
        if (!nick) nick = 'Anonymous';
        const taken = [state.nick, ...[...state.peers.values()].filter((p) => p !== peer && p.ready).map((p) => p.nick)].map(skeleton);
        if (taken.includes(skeleton(nick)) || mixedName(nick)) nick += ' (' + peer.tag.slice(0, 5) + ')';
        peer.nick = nick; // fest für die ganze Sitzung
        state.known.set(peer.idKey, { nick });
        state.seen.add(peer.idKey);
        renderPeers();
        system([{ b: nick }, ' joined. Compare the full safety code in the participant list in person.']);
      }
      if (!$('qr').hidden) hideQr();
      afterReady(peer);
      if (state.keep && !state.self && !state.own.has(peer.idKey) && typeof m.ph === 'string') {
        const have = state.pics.get(peer.idKey);
        if (m.ph === '') { if (have) onPic(peer, { d: '' }); }
        else if (!have || have.h !== m.ph) sendTo(peer, { k: 'pic?' });
        renderHeadPic();
      }
    }
    // Blockierte bekommen kein Profilbild und kein Postfach, ihr Bild und ihre Hinweise erscheinen nicht.
    const ub = isUBlocked(peer.idKey);
    if (res.missing > 0 && !ub) {
      system([String(res.missing) + ' message(s) from ', { b: peer.nick }, ' are missing (lost or withheld).'], true);
    }
    if (res.late && !ub) system(['Late message from ', { b: peer.nick }, ':'], true);
    if (m.k === 'dup') {
      if (ub) return;
      // Kann der Empfänger nicht selbst prüfen: als Aussage des Absenders zeigen, einmal pro Teilnehmer.
      if (peer.dupSeen) return;
      peer.dupSeen = true;
      system([{ b: peer.nick }, ' reports: your identity is connected to them a second time. If that is true, your tab was copied: press Panic and invite again.'], true);
      return;
    }
    if (m.k === 'pic?') { if (state.keep && !state.self && !ub) sendMyPic(peer); return; }
    if (m.k === 'pic') { if (!ub) onPic(peer, m); return; }
    if (m.k === 'devs') { if (!ub) onDevs(peer, m); return; }
    if (m.k === 'dev-claim') { onClaim(peer, m); return; }
    if (m.k === 'answered' && state.own.has(peer.idKey)) { if (ring && ring.cid === m.cid) { stopRing(false); system(['Call answered on your other device.']); } return; }
    if (m.k === 'call') { if (!isUBlocked(peer.idKey)) onCall(peer, m); return; }
    if (m.k === 'mbox') { if (!ub) onMbox(peer, m); return; }
    handleContent(peer, m);
  }

  // Inhalte: live über die Ratchet oder aus dem Postfach (dann ist peer ein Stellvertreter).
  function handleContent(peer, m) {
    if (isUBlocked(peer.idKey) && m.k !== 'adm' && m.k !== 'move' && m.k !== 'kicked') return;
    // Kopie-Verdacht oder pausierte Neuverbindung: von dort keine Admin-Befehle annehmen.
    if (m.k === 'adm' || m.k === 'move' || m.k === 'kicked') {
      if (state.blocked.has(peer.idKey)) return;
      // Pausierte Neuverbindung: nicht verwerfen, sondern vormerken, bis der Nutzer die Neuverbindung bestätigt.
      if (state.held.has(peer.idKey)) { admHold(peer, m.k, m.k === 'kicked' ? null : m); return; }
    }
    if (m.k === 'adm') { onAdm(peer, m); return; }
    if (m.k === 'move') { onMove(peer, m); return; }
    if (m.k === 'kicked') { onKicked(peer); return; }
    if (m.k === 'file') { onFileStart(peer, m); return; }
    if (m.k === 'fchunk') { onFileChunk(peer, m); return; }
    if (m.k === 'react' || m.k === 'del') { onMsgAction(peer, m, state.own.has(peer.idKey)); return; }
    if (m.k === 'text' && typeof m.text === 'string') {
      const mid = MID_RE.test(m.id) ? m.id : null;
      if (mid && onMsgAction.tomb && onMsgAction.tomb.has((state.own.has(peer.idKey) ? 'me' : peer.idKey) + '|' + mid)) return; // schon gelöscht
      const re = cleanRe(m.re);
      if (state.own.has(peer.idKey)) {
        addMessage({ mine: true, nick: state.nick, via: ownName(peer.idKey), text: m.text.slice(0, 8000), ttl: clampTtl(m.ttl), ts: m.ts, mid, owner: 'me', re });
        return;
      }
      addMessage({ mine: false, nick: peer.nick, tag: peer.tag, ok: groupVerified(peer.idKey), text: m.text.slice(0, 8000), ttl: clampTtl(m.ttl), ts: m.ts, mid, owner: peer.idKey, re });
      toParent({ type: 'unread' });
    }
  }

  function dropPeer(id, silent) {
    const peer = state.peers.get(id);
    if (!peer) return;
    if (state.link && peer === state.linkPeer && !state.linkDone) { toParent({ type: 'link-fail', why: 'left' }); state.linkPeer = null; }
    if (call && call.members.has(id)) leaveMember(id, silent ? '' : ' left the call.');
    if (call) call.rung.delete(id);
    if (ring && ring.from === id) stopRing(true);
    if (acceptRing.cid && acceptRing.from === id) { acceptRing.cid = null; if (acceptRing.local) { acceptRing.local.getTracks().forEach((t) => t.stop()); acceptRing.local = null; } } // Anrufer weg, während wir annehmen
    state.peers.delete(id);
    const wasReady = peer.ready;
    peer.ready = false;
    if (wasReady && !silent && peer.r) {
      // Verlassen meldet der Server, nicht der Teilnehmer. 5 Minuten lang wird geprüft, ob von der
      // alten Sitzung doch noch echte Nachrichten kommen (vorgetäuschtes Verlassen).
      state.zombies.set(id, peer);
      setTimeout(() => { if (state.zombies.get(id) === peer) { state.zombies.delete(id); burn(peer); } }, 300000);
    } else burn(peer);
    renderPeers();
    if (!silent && wasReady) system([{ b: peer.nick }, ' left the room.']);
  }

  function burn(peer) {
    if (peer.r) { dropEph(peer.r.dhs); wipe(peer.r.rk); peer.r = null; }
    dropEph(peer.myEph);
  }

  // Echte Nachricht über eine angeblich verlassene Sitzung: der Server hat das Verlassen vorgetäuscht.
  async function onZombie(from, zombie, d) {
    let res;
    try { res = await withLock(zombie, () => (zombie.r ? open(zombie, d) : null)); } catch { return; }
    if (!res || !res.m) return;
    state.zombies.delete(from);
    burn(zombie);
    const now = [...state.peers.values()].find((p) => p.ready && p.idKey === zombie.idKey);
    state.verified.delete(zombie.idKey);
    state.blocked.add(zombie.idKey);
    renderPeers();
    system(['WARNING: genuine messages are still arriving from the earlier connection of ', { b: zombie.nick }, '.',
      now ? ' The new connection with this name is probably a copy.' : ' The departure was faked.',
      ' Nothing more is sent to this identity. Contact the person directly and invite them again.'], true);
  }

  // ---------- Senden ----------
  function clampTtl(t) { return [0, 30, 300, 3600].includes(t) ? t : 300; }

  function recipients(quiet) {
    const say = quiet ? () => {} : toast; // zweite Prüfung ohne doppelte Hinweise
    // Ohne Verbindung zum Server geht nichts hinaus (ausser in «Notes to self», das nur hier liegt).
    if (!state.self && !(state.ws && state.ws.readyState === WebSocket.OPEN)) { say('Not connected. Nothing was sent; your text is still here.'); return null; }
    const ready = [...state.peers.values()].filter((p) => p.ready && !state.blocked.has(p.idKey) && !state.held.has(p.idKey) && !isUBlocked(p.idKey));
    const paused = [...state.peers.values()].filter((p) => p.ready && !state.gone.has(p.idKey) && (state.blocked.has(p.idKey) || state.held.has(p.idKey)));
    if (paused.length) say('Not sent to: ' + paused.map((p) => p.nick).join(', ') + ' (paused, see participant list).');
    // Gespeicherter Chat: auch wer gerade nicht da ist, bekommt es über sein Postfach.
    if (!ready.length && (offTargets().length || state.self)) return ready;
    if (!ready.length) { if (!paused.length) say('Nobody in the room yet. Invite someone first.'); return null; }
    return ready;
  }

  async function onSend(e) {
    e.preventDefault();
    const ta = $('text');
    const text = ta.value.trim();
    if (!text) return;
    const ready = recipients();
    if (!ready) return;
    const online = state.ws && state.ws.readyState === WebSocket.OPEN;
    if (!online && (ready.length || offTargets().length)) { toast('Not connected. Nothing was sent; your text is still here.'); return; }
    const ttl = clampTtl(Number($('ttl').value));
    ta.value = '';
    ta.style.height = 'auto';
    const id = hex(rand(16));
    const re = replyTo && findMsg(replyTo.id, replyTo.own) ? { id: replyTo.id, o: ownerOut(replyTo.own), nick: replyTo.nick, text: replyTo.text } : null;
    clearReply();
    const body = { k: 'text', text, ttl, id };
    if (re) body.re = re;
    const res = await Promise.all([...ready.map((p) => sendTo(p, body)), sendOff(body)]);
    const live = res.slice(0, ready.length);
    const off = res[ready.length] || [];
    const any = live.some(Boolean) || off.some(Boolean);
    // Nichts ist hinausgegangen (Verbindung während des Verschlüsselns verloren): Text zurück, nichts anzeigen.
    if (!any && (live.length || off.length)) {
      // Inzwischen weitergetippt: den ersten Entwurf davor setzen, nichts überschreiben.
      ta.value = ta.value ? text + '\n' + ta.value : text;
      const rw = re && !replyTo ? findMsg(re.id) : null;
      if (rw) setReply(rw); // Antwortbezug wiederherstellen
      toast('Connection lost. Nothing was sent; your text is still here.');
      return;
    }
    addMessage({ mine: true, nick: state.nick, text, ttl, ts: Date.now(), mid: id, owner: 'me', re });
    if (live.includes(false) || off.includes(false)) toast('Connection lost while sending. Not everyone may have received this.');
  }

  // ---------- Darstellung (nur textContent, nie innerHTML) ----------
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function renderPeers() {
    const list = $('peer-list');
    list.replaceChildren();
    const me = el('li', 'peer me');
    me.append(el('span', 'name', state.nick + ' (you)'));
    const mine = [...state.peers.values()].filter((p) => p.ready && state.own.has(p.idKey));
    if (mine.length) me.append(el('span', 'peer-sub', 'Also here: ' + mine.map((p) => ownName(p.idKey)).join(', ')));
    if (state.keep && otherPeople() >= 2 && isAdmin(myKey())) me.append(el('span', 'peer-sub peer-admin', 'Group admin'));
    list.append(me);
    const ready = [...state.peers.values()].filter((p) => p.ready && !state.own.has(p.idKey));
    for (const p of ready) {
      const ok = groupVerified(p.idKey);
      const via = ok && !state.verified.has(p.idKey);
      const li = el('li', 'peer' + (ok ? ' verified' : ''));
      const btn = el('button', 'verify-btn', ok ? '✓ verified' : 'Mark as verified');
      btn.type = 'button';
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (state.blocked.has(p.idKey)) return;
        if (state.held.has(p.idKey)) { state.held.delete(p.idKey); state.verified.add(p.idKey); runAdmPending(); }
        else if (state.verified.has(p.idKey)) state.verified.delete(p.idKey); else state.verified.add(p.idKey);
        renderPeers();
      });
      if (state.held.has(p.idKey)) {
        btn.textContent = 'Reconnected: confirm';
        li.classList.add('held');
      }
      if (state.blocked.has(p.idKey)) { btn.disabled = true; btn.textContent = state.gone.has(p.idKey) ? 'removed device' : 'blocked: possible copy'; li.classList.add('blocked'); }
      if (via && !state.blocked.has(p.idKey) && !state.held.has(p.idKey)) { btn.textContent = '✓ via linked device'; btn.disabled = true; }
      const devs = groupOf(p.idKey).size;
      li.append(el('span', 'name', p.nick));
      if (devs > 1) li.append(el('span', 'peer-sub', 'Linked device · ' + devs + ' devices'));
      if (state.keep && otherPeople() >= 2 && isAdmin(p.idKey)) li.append(el('span', 'peer-sub peer-admin', 'Group admin'));
      li.append(el('code', 'safety', p.safety), btn);
      userActions(li, p.idKey);
      adminActions(li, p.idKey);
      list.append(li);
    }
    // Gespeicherte Gruppe: wer gerade nicht verbunden ist, steht auch in der Liste (für Admins entfernbar).
    if (state.keep && !state.self) {
      const live = new Set(ready.map((p) => p.idKey));
      const seenGroups = new Set();
      for (const [k, info] of state.known) {
        if (live.has(k) || state.blocked.has(k) || state.gone.has(k) || state.own.has(k)) continue;
        const g = [...groupOf(k)].sort()[0];
        if (seenGroups.has(g) || [...groupOf(k)].some((x) => live.has(x))) continue;
        seenGroups.add(g);
        const li = el('li', 'peer off');
        li.append(el('span', 'name', info.nick), el('span', 'peer-sub', 'Not connected right now'));
        if (otherPeople() >= 2 && isAdmin(k)) li.append(el('span', 'peer-sub peer-admin', 'Group admin'));
        userActions(li, k);
        adminActions(li, k);
        list.append(li);
      }
    }
    $('peer-count').textContent = String(ready.length + 1);
    updateBlockMenu();
    // Geprüfte, pausierte und blockierte Kontakte samt Namen bleiben im verschlüsselten Tresor der Chat-Liste.
    saveState();
  }
  function saveState() {
    toParent({ type: 'save', admins: [...state.admins], admVote: state.admVotes ? { s: state.admSince, v: [...state.admVotes] } : null, admPend: state.admPending ? [...state.admPending.values()] : [], ublock: [...state.ublock], verified: [...state.verified], held: [...state.held], blocked: [...state.blocked], known: [...state.known].map(([k, v]) => [k, v.nick]), ...devState(), off: offState() });
  }

  // Systemzeile aus Teilen: Strings, {b: Name} fett, {c: Code}. Namen nie in den Fliesstext mischen.
  function system(parts, isWarn) {
    const n = el('div', 'system' + (isWarn ? ' warn' : ''));
    for (const p of parts) {
      if (typeof p === 'string') n.append(document.createTextNode(p));
      else if (p.b != null) n.append(el('strong', 'sys-name', p.b));
      else if (p.c != null) n.append(el('code', 'sys-code', p.c));
    }
    $('messages').append(n);
    n.scrollIntoView({ block: 'end' });
  }

  // Blasen wie in einer Messenger-App: Name oben (nur bei anderen, nur am Anfang einer Gruppe),
  // Uhrzeit unten. Aufeinanderfolgende Nachrichten derselben Person innert 3 Minuten bilden eine Gruppe.
  // Name, Profilbild im Kopf und Kopfbereich am Anfang des Verlaufs (wie in iOS-Nachrichten)
  function initials(name) {
    const w = String(name || '').trim().split(/\s+/).filter(Boolean);
    const first = (x) => (x ? [...x][0] : '');
    return ((first(w[0]) + (w.length > 1 ? first(w[w.length - 1]) : '')) || '#').toUpperCase();
  }
  // ---------- Profilfotos: nur Ende-zu-Ende, nie über den Server im Klartext ----------
  function validPic(pic) {
    return !!pic && typeof pic === 'object' && typeof pic.d === 'string' && pic.d.length > 100 && pic.d.length <= 64000 && /^[A-Za-z0-9_-]+$/.test(pic.d) && typeof pic.h === 'string' && /^[0-9a-f]{16}$/.test(pic.h);
  }
  const picUrls = new Map();
  function picUrl(pic) {
    let u = picUrls.get(pic.h);
    if (!u) { u = URL.createObjectURL(new Blob([b64u.dec(pic.d)], { type: 'image/jpeg' })); picUrls.set(pic.h, u); }
    return u;
  }
  function headPic() {
    // Zweierchat: Foto des einzigen Kontakts im Kopf und in der Einleitung zeigen
    if (!state.keep || state.self || !state.pics) return null;
    const keys = [...state.known.keys()].filter((k) => !state.own.has(k));
    return keys.length === 1 ? state.pics.get(keys[0]) || null : null;
  }
  function renderHeadPic() {
    const pic = headPic();
    for (const id of ['room-avatar', 'intro-avatar']) {
      const box = $(id);
      if (!box) continue;
      let img = box.querySelector('img.pic');
      if (!pic) { if (img) img.remove(); box.classList.remove('has-pic'); continue; }
      if (!img) { img = document.createElement('img'); img.className = 'pic'; img.alt = ''; box.prepend(img); }
      img.src = picUrl(pic);
      box.classList.add('has-pic');
    }
  }
  function sendMyPic(peer) {
    if (state.own.has(peer.idKey)) return;
    sendTo(peer, state.myPic ? { k: 'pic', d: state.myPic.d } : { k: 'pic', d: '' });
  }
  async function onPic(peer, m) {
    if (state.own.has(peer.idKey) || !state.keep || state.self) return;
    if (m.d === '') { if (state.pics.delete(peer.idKey)) { toParent({ type: 'pic', key: peer.idKey, pic: null }); renderHeadPic(); } return; }
    if (typeof m.d !== 'string' || m.d.length > 64000 || !/^[A-Za-z0-9_-]+$/.test(m.d)) return;
    let bytes;
    try { bytes = b64u.dec(m.d); } catch { return; }
    if (bytes.length < 100 || bytes[0] !== 0xff || bytes[1] !== 0xd8 || bytes[2] !== 0xff) return; // nur JPEG
    const h = hex(await subtle.digest('SHA-256', bytes)).slice(0, 16);
    const pic = { d: m.d, h };
    state.pics.set(peer.idKey, pic);
    toParent({ type: 'pic', key: peer.idKey, pic });
    renderHeadPic();
  }

  function showRoomName() {
    const named = !!(state.keep && state.name);
    const name = named ? state.name : state.room ? state.room.roomId.slice(0, 4).toUpperCase() + '·' + state.room.roomId.slice(4, 8).toUpperCase() : '';
    $('room-code').textContent = name;
    let hue = 0;
    for (const ch of name) hue = (hue * 31 + ch.codePointAt(0)) % 360;
    for (const id of ['room-avatar', 'intro-avatar']) $(id).style.setProperty('--hue', String(hue));
    $('room-init').textContent = $('intro-init').textContent = named ? initials(name) : '';
    // Quick Room: Tikho-Zeichen statt Initialen, damit der Kopf wie in der App aussieht
    $('room-avatar').hidden = !named && EMBED;
    $('room-avatar').classList.toggle('quick', !named);
    $('intro-name').textContent = named ? name : 'Quick room';
    $('intro-avatar').classList.toggle('quick', !named);
    renderHeadPic();
    // Quick Room: keine Postfächer, nichts bleibt
    if (!state.keep) $('intro-text').textContent = 'End-to-end encrypted. Nothing is stored on this device: messages only reach people who are here right now, and leaving the room erases the keys. The other person can choose to save the chat on their device.';
  }
  // Zeittrenner: am Anfang und nach mehr als einer Stunde Pause
  let lastMsgAt = 0;
  function timeSep(at) {
    if (at - lastMsgAt < 3600000 && new Date(at).getDate() === new Date(lastMsgAt).getDate()) { lastMsgAt = at; return; }
    lastMsgAt = at;
    const d = new Date(at);
    const day = d.toDateString() === new Date().toDateString() ? 'Today'
      : d.toDateString() === new Date(Date.now() - 864e5).toDateString() ? 'Yesterday'
        : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
    $('messages').append(el('div', 'day-sep', day + ' ' + d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })));
  }

  function addMessage({ mine, nick, tag, ok, text, ttl, ts, via, node, mid, owner, re, kind, media }) {
    const at = Number.isFinite(ts) && ts < Date.now() + 300000 && Date.now() - ts < (replaying ? 4e12 : 31 * 864e5) ? ts : Date.now();
    const dup = mid && findMsg(mid, owner || (mine ? 'me' : '')); // doppelt angekommen (gleicher Absender, gleiche ID)
    if (dup) return dup;
    timeSep(at);
    const who = mine ? 'me' : 'p:' + nick + '|' + (tag || '');
    const wrap = el('div', 'msg' + (mine ? ' mine' : ''));
    wrap.dataset.who = who;
    wrap.dataset.at = String(at);
    wrap.dataset.nick = mine ? 'You' : nick;
    if (mid) wrap.dataset.mid = mid;
    wrap.dataset.owner = owner || (mine ? 'me' : '');
    if (kind) wrap.dataset.kind = kind;
    const prev = $('messages').lastElementChild;
    const cont = !!(prev && prev.classList.contains('msg') && prev.dataset.who === who && Math.abs(at - Number(prev.dataset.at)) < 180000);
    if (cont) { wrap.classList.add('cont'); prev.classList.add('has-next'); }
    if (!mine && !cont) {
      const head = el('div', 'meta head');
      head.append(el('span', 'who', nick));
      if (tag) { // bindet den Namen an den Sicherheitscode; als Schild, die Ziffern beim Antippen
        const sh = el('button', 'shield' + (ok ? ' ok' : ''));
        sh.type = 'button';
        sh.setAttribute('aria-label', (ok ? 'Verified · ' : 'Not verified · ') + 'code ' + tag);
        sh.innerHTML = ok ? '<svg viewBox="0 0 16 16"><path d="M8 1.5 2.5 3.6v4c0 3.2 2.3 5.6 5.5 6.9 3.2-1.3 5.5-3.7 5.5-6.9v-4z"/><path class="ck" d="m5.4 8.1 1.8 1.8 3.4-3.6"/></svg>' : '<svg viewBox="0 0 16 16"><path d="M8 1.5 2.5 3.6v4c0 3.2 2.3 5.6 5.5 6.9 3.2-1.3 5.5-3.7 5.5-6.9v-4z"/></svg>';
        const code = el('code', 'tag' + (ok ? ' ok' : ''), tag);
        code.hidden = true;
        sh.addEventListener('click', (e) => { e.stopPropagation(); code.hidden = !code.hidden; });
        head.append(sh, code);
      }
      wrap.append(head);
    }
    const foot = el('div', 'meta foot');
    if (via) foot.append(el('span', 'via', via));
    foot.append(el('span', 'when', new Date(at).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })));
    if (ttl) {
      // Selbstzerstörung ab dem Lesen: eigene Nachrichten sofort, fremde erst, wenn sie sichtbar waren.
      wrap.dataset.ttl = String(ttl);
      wrap.dataset.max = String(Math.min(Date.now(), at) + UNREAD_MAX_MS); // ab dem Sendezeitpunkt, nicht ab dem Empfang
      if (mine) wrap.dataset.end = String(Date.now() + ttl * 1000);
      foot.append(el('span', 'ttl', ''));
    }
    if (re) wrap.append(quoteNode(re));
    if (node) { const box = el('div', 'text media'); box.append(node); wrap.append(box); }
    else wrap.append(el('div', 'text', text));
    wrap.append(el('div', 'reacts'), foot);
    if (mid) gestures(wrap);
    if (!replaying) wrap.classList.add('pop');
    $('messages').append(wrap);
    if (!replaying) wrap.scrollIntoView({ block: 'end', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    // Verlauf: nur ohne Selbstzerstörung und nie «einmal ansehen».
    if (histOn() && mid && !ttl && !(media && media.once)) {
      wrap.dataset.hist = '1';
      if (!replaying) toParent({ type: 'hist-add', item: { mid, mine: !!mine, nick: mine ? '' : nick, tag: tag || '', owner: owner || '', via: via || '', text: node ? '' : text, re: re || null, ts: at, kind: kind || '', media: media ? { name: media.name, size: media.size, w: media.w, h: media.h, dur: media.dur } : null } });
    }
    if (!replaying && mid) {
      const pv = ttl || (media && media.once) ? 'Disappearing message' : media ? (/^image\//.test(media.type || '') || media.w ? 'Photo' : media.dur ? 'Voice message' : 'File') : String(text || '').replace(/\s+/g, ' ').slice(0, 90);
      toParent({ type: 'preview', p: { t: pv, mine: !!mine, ts: at, eph: !!ttl } });
    }
    if (ttl && !mine) watchRead(wrap);
    sweepExpired();
    return wrap;
  }



  // ---------- Verlauf ----------
  // Gespeichert wird in der Chat-Liste (Tresor, mit dem Tresor-Schlüssel verschlüsselt), nicht hier:
  // dieser Rahmen meldet nur neue Nachrichten, Reaktionen und Löschungen und bekommt beim Öffnen
  // den Verlauf zurück. Nichts davon verlässt das Gerät.
  let replaying = false;
  // «Notes to self»: kein Server, keine Teilnehmer, keine Anrufe.
  function selfMode() {
    for (const id of ['call-btn', 'video-btn', 'invite-btn', 'peers-btn', 'sec-btn']) if ($(id)) $(id).hidden = true;
    for (const b of document.querySelectorAll('#more-menu button')) if (b.id !== 'panic-btn' && b.id !== 'more-panic') b.hidden = true;
    $('status').textContent = 'only you · on this device';
    if ($('intro-text')) $('intro-text').textContent = 'Only on this device, encrypted with your vault. Nothing goes to the server.';
    $('status').classList.add('ok');
    $('ttl').value = '0';
  }
  function histOn() { return !!state.keep && state.histKeep !== 0; }
  function askHist() {
    return new Promise((resolve) => {
      const t = setTimeout(() => { askHist.done = null; resolve(null); }, 4000);
      askHist.done = (h) => { clearTimeout(t); askHist.done = null; resolve(h); };
      toParent({ type: 'hist-get' });
    });
  }
  function replayHist(h) {
    replaying = true;
    const media = h.media && typeof h.media === 'object' ? h.media : {};
    try {
      for (const it of h.items) {
        if (!it || typeof it !== 'object' || !MID_RE.test(it.mid || '')) continue;
        const md = it.media && typeof it.media === 'object' ? it.media : null;
        const kind = it.kind === 'image' || it.kind === 'audio' || it.kind === 'file' ? it.kind : '';
        const mine = it.mine === true;
        const nick = mine ? state.nick : String(it.nick || 'Anonymous').slice(0, 60);
        const node = md && kind ? mediaNode(kind, cleanFileName(md.name), Number(md.size) || 0, Number(md.w) || 0, Number(md.h) || 0, { dur: Number(md.dur) || 0, mine }) : null;
        if (kind && !node) continue;
        const wrap = addMessage({ mine, nick, tag: String(it.tag || '').slice(0, 40), ok: !mine && groupVerified(it.owner), text: String(it.text || '').slice(0, 8000), ts: Number(it.ts), via: String(it.via || '').slice(0, 60) || undefined, node, mid: it.mid, owner: String(it.owner || ''), re: cleanRe(it.re), kind: kind || undefined, media: md ? { ...md } : null });
        if (!wrap) continue;
        if (it.del) { applyDelete(wrap); continue; }
        if (it.reacts && typeof it.reacts === 'object') for (const [who, e] of Object.entries(it.reacts)) if (REACTS.includes(e)) applyReact(wrap, who, e);
        const b = media[it.owner + '|' + it.mid];
        if (node && b instanceof Uint8Array) showMedia(wrap, b, kind, cleanFileName(md.name), b.length);
        else if (node) failMedia(wrap, 'Not kept on this device.');
      }
    } finally { replaying = false; }
    const m = $('messages');
    m.scrollTop = m.scrollHeight;
  }

  // ---------- Offline-Zustellung (Protokoll v6) ----------
  // Ist ein bekanntes Gerät nicht verbunden, legt der Absender die Nachricht verschlüsselt in dessen
  // Postfach auf dem Server. Der Server hält nur Geheimtext, je nach Einstellung des Chats bis 30 Tage (Dateien 7), und löscht nach dem Abholen.
  //  - Postfach: Adresse = SHA-256('sx-mbox' | Geheimnis). Abholen kann nur, wer das Geheimnis kennt.
  //  - Postfach-Schlüssel je Gerät und Chat: X25519 + ML-KEM-1024, alle 24 h neu, alte 31 Tage aufbewahrt (streng 72 h)
  //    (Forward Secrecy für Offline-Nachrichten in diesem Takt, nicht pro Nachricht wie in der Ratchet).
  //  - Paargeheimnis: jede Seite schickt der anderen über den bestehenden Ende-zu-Ende-Kanal einen
  //    eigenen Zufallswert. Nur die beiden kennen beide Werte: das authentisiert den Absender
  //    (post-quantum, weil der Kanal es ist) und schliesst andere Teilnehmer aus.
  //  - Schlüssel = HKDF(Paargeheimnis || DH(eph, Postfach) || ML-KEM-Kapsel) über Raum, Richtung und Schlüssel-ID.
  //  - Nur gespeicherte Chats; im Quick Room gibt es nichts, das bis später hält.
  // Aufbewahrung: Standard 30 Tage (Dateien 7), «streng» 24 h. Die Postfach-Schlüssel bleiben so lange,
  // wie Umschläge dafür liegen können: Standard 31 Tage, streng 72 h.
  const OFF_KEY_MS = 24 * 3600 * 1000;
  const offKeepMs = () => (state.offDays === 1 ? 72 : 31 * 24) * 3600 * 1000;
  const offMaxAge = () => (state.offDays === 1 ? 25 : 30 * 24 + 1) * 3600 * 1000;
  const OFF_KINDS = new Set(['text', 'react', 'del', 'file', 'fchunk', 'call', 'adm', 'move', 'kicked']);
  const B64U_RE = /^[A-Za-z0-9_-]+$/;
  const offPeers = new Map(); // Stellvertreter je Identität für Offline-Inhalte
  const offSeen = new Set();
  async function makeMboxKey() {
    const x = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const pk8 = new Uint8Array(await subtle.exportKey('pkcs8', x.privateKey));
    const xPub = new Uint8Array(await subtle.exportKey('raw', x.publicKey));
    const q = SXPQ.kem.keygen();
    const k = { kid: b64u.enc(rand(8)), at: Date.now(), x: b64u.enc(pk8), xPub: b64u.enc(xPub), qek: b64u.enc(q.publicKey), qdk: b64u.enc(q.secretKey) };
    wipe(pk8, q.secretKey);
    return k;
  }
  async function initOff(spec) {
    const o = spec && spec.off && typeof spec.off === 'object' ? spec.off : null;
    state.off = {
      s: o && /^[0-9a-f]{64}$/.test(o.s) ? o.s : hex(rand(32)),
      keys: o && Array.isArray(o.keys) ? o.keys.filter((k) => k && B64U_RE.test(k.kid || '') && Number(k.at) > 0) : [],
      peers: new Map(o && Array.isArray(o.peers) ? o.peers.filter((p) => Array.isArray(p) && typeof p[0] === 'string' && p[1] && typeof p[1] === 'object') : []),
      seen: o && Array.isArray(o.seen) ? o.seen.filter((x) => Array.isArray(x) && typeof x[0] === 'string' && B64U_RE.test(x[0]) && Number.isFinite(x[1]) && (x[2] === undefined || (typeof x[2] === 'string' && B64U_RE.test(x[2]))) && (x[3] === undefined || Number.isFinite(x[3]))).slice(-OFF_SEEN_ALL) : [],
      floor: o && Number.isFinite(o.floor) ? Math.min(o.floor, Date.now()) : 0,
      fl: offFloors(o && o.fl),
    };
    state.off.addr = hex(await sha256(enc.encode('sx-mbox|' + state.off.s)));
    await rotateMbox(false);
  }
  async function rotateMbox(announce) {
    const o = state.off;
    if (!o) return;
    const now = Date.now();
    o.keys = o.keys.filter((k) => now - k.at < offKeepMs()).slice(-32);
    const newest = o.keys[o.keys.length - 1];
    if (newest && now - newest.at < OFF_KEY_MS) return;
    o.keys.push(await makeMboxKey());
    saveState();
    if (announce) for (const p of state.peers.values()) if (p.ready) sendMbox(p);
  }
  function offState() {
    const o = state.off;
    return o ? { s: o.s, keys: o.keys, peers: [...o.peers].slice(-64), seen: o.seen, floor: o.floor, fl: o.fl } : undefined;
  }
  const OFF_SEEN_ONE = 2000; // gesehene Umschläge je Absender
  const OFF_SEEN_ALL = 6000; // insgesamt
  // Untergrenzen je Absender: ältere als 31 Tage sind wirkungslos (Altersgrenze) und fallen weg; von den
  // übrigen bleiben die 128 jüngsten, damit viele Wegwerf-Identitäten keine echte Untergrenze verdrängen.
  function offFloors(x) {
    const out = {};
    if (!x || typeof x !== 'object') return out;
    const now = Date.now();
    const l = Object.entries(x).filter(([k, t]) => B64U_RE.test(k) && k.length <= 16 && Number.isFinite(t) && now - t <= 31 * 864e5)
      .sort((a, b) => b[1] - a[1]).slice(0, 128);
    for (const [k, t] of l) out[k] = Math.min(t, now + 300000);
    return out;
  }
  // Gesehene Umschläge: [ersten 16 Zeichen von e, Zeitstempel, Absender-Kürzel]. Je Absender höchstens
  // OFF_SEEN_ONE, insgesamt OFF_SEEN_ALL. Was ein Absender älter schickt als sein ältester verdrängter Eintrag
  // (seine Untergrenze), gilt als gesehen. Ein Kontakt kann so nur seine eigene Untergrenze anheben, nie die
  // eines anderen. Der Zeitstempel zählt höchstens bis «jetzt». Einträge bleiben 31 Tage (längste Frist + 1 Tag),
  // unabhängig vom gewählten Modus, damit ein Wechsel von «streng» auf 30 Tage kein Fenster öffnet.
  // (floor ohne Absender stammt von älteren Versionen und wird nicht mehr angehoben.)
  const offWho = (from) => from.slice(0, 16);
  function offIsNew(e, ts, from) {
    const o = state.off;
    if (!o) return true;
    const tag = e.slice(0, 16), who = offWho(from);
    const now = Date.now();
    o.seen = (o.seen || []).filter((x) => now - x[1] <= 31 * 864e5);
    if (o.floor && ts <= o.floor) return false;
    if (o.fl && o.fl[who] && ts <= o.fl[who]) return false;
    return !o.seen.some((x) => x[0] === tag);
  }
  function offMark(e, ts, from) {
    const o = state.off;
    if (!o) return;
    const tag = e.slice(0, 16), who = offWho(from);
    if (o.seen.some((x) => x[0] === tag)) return;
    // Gespeichert wird auch der echte Zeitstempel (4. Feld): Die Untergrenze muss ihn abdecken, auch wenn die Uhr
    // des Absenders vorgeht; der auf «jetzt» begrenzte Wert dient nur dem Aufräumen nach 31 Tagen.
    o.seen.push([tag, Math.min(ts, Date.now()), who, ts]);
    o.fl = o.fl || {};
    const evict = (w) => {
      let i = -1;
      for (let j = 0; j < o.seen.length; j++) if (o.seen[j][2] === w && (i < 0 || o.seen[j][1] < o.seen[i][1])) i = j;
      if (i < 0) return;
      const x = o.seen[i];
      // Einträge älterer Versionen haben keinen Absender: Sie heben die gemeinsame Untergrenze (wie früher).
      if (w === undefined) o.floor = Math.max(o.floor || 0, x[1]);
      else o.fl[w] = Math.max(o.fl[w] || 0, Number.isFinite(x[3]) ? x[3] : x[1]);
      o.seen.splice(i, 1);
    };
    if (o.seen.filter((x) => x[2] === who).length > OFF_SEEN_ONE) evict(who);
    if (o.seen.length > OFF_SEEN_ALL) {
      if (o.seen.some((x) => x[2] === undefined)) evict(undefined); // zuerst die alten ohne Absender
      else {
        const n = new Map();
        for (const x of o.seen) n.set(x[2], (n.get(x[2]) || 0) + 1);
        evict([...n].sort((a, b) => b[1] - a[1])[0][0]); // beim Absender mit den meisten Einträgen
      }
    }
    if (Object.keys(o.fl).length > 160) o.fl = offFloors(o.fl);
    saveState();
  }
  // VoIP-Token der iOS-App: Apple weckt damit das Gerät nur für Anrufe (CallKit), ohne Inhalt.
  // t (Anrufe wecken) nur mit Zustimmung, n (Meldungen) unabhängig davon.
  function cleanVoip(x) {
    if (!x || typeof x !== 'object') return null;
    const t = typeof x.t === 'string' && /^[0-9a-f]{64,200}$/.test(x.t) ? x.t : null;
    const n = typeof x.n === 'string' && /^[0-9a-f]{64,200}$/.test(x.n) ? x.n : null;
    const off = !t && typeof x.x === 'string' && /^[0-9a-f]{64,200}$/.test(x.x) ? x.x : null; // ausgeschaltet: überall abmelden
    if (!t && !n && !off) return null;
    return { t, dev: !!x.dev, b: typeof x.b === 'string' && /^[a-z0-9.]{3,64}$/.test(x.b) ? x.b : null, n, x: off };
  }
  function openMbox() {
    if (!state.keep || !state.off || !state.ws || state.ws.readyState !== WebSocket.OPEN) return;
    state.ws.send(JSON.stringify({ type: 'mbox', s: state.off.s, p: state.push || null, v: state.voip && state.voip.t ? state.voip.t : null, vx: state.voip && state.voip.x ? state.voip.x : undefined, vd: !!(state.voip && state.voip.dev), vb: state.voip && state.voip.b ? state.voip.b : undefined, n: state.voip && state.voip.n ? state.voip.n : null })); // n: Meldungs-Token der iOS-App
    // Abmelden der alten Weckkennung erledigt (der Server entfernt sie aus allen Chats): dem Elternfenster melden,
    // damit sie danach kein Chat mehr an den Server schickt.
    if (state.voip && state.voip.x) state.vxAsk = state.voip.x; // gemeldet wird erst, wenn der Server bestätigt (vx-ok)
    if (offMuted() || state.offWanted) mboxOff(); // alle Kontakte hier blockiert oder Chat gelöscht: keine Push- und Weckadressen hinterlassen
  }
  // Alle Kontakte dieses Chats sind vom Nutzer blockiert (typisch: Zweierchat mit einer blockierten Person).
  function offMuted() {
    const others = [...state.known.keys()].filter((k) => k !== myKey() && !state.own.has(k));
    return others.length > 0 && others.every((k) => isUBlocked(k));
  }
  function sendMbox(peer) {
    const o = state.off;
    if (!state.keep || !o || !o.keys.length || state.blocked.has(peer.idKey) || isUBlocked(peer.idKey)) return;
    const k = o.keys[o.keys.length - 1];
    let p = o.peers.get(peer.idKey);
    if (!p) { p = {}; o.peers.set(peer.idKey, p); }
    if (!p.mine) { p.mine = b64u.enc(rand(32)); saveState(); }
    sendTo(peer, { k: 'mbox', a: o.addr, kid: k.kid, x: k.xPub, q: k.qek, s: p.mine });
  }
  function onMbox(peer, m) {
    if (!state.keep || !state.off || state.blocked.has(peer.idKey)) return;
    if (typeof m.a !== 'string' || !/^[0-9a-f]{64}$/.test(m.a) || typeof m.kid !== 'string' || !B64U_RE.test(m.kid) || m.kid.length > 16) return;
    if (typeof m.x !== 'string' || typeof m.q !== 'string' || typeof m.s !== 'string') return;
    let x, q, s;
    try { x = b64u.dec(m.x); q = b64u.dec(m.q); s = b64u.dec(m.s); } catch { return; }
    if (x.length !== 32 || q.length !== EK_LEN || s.length !== 32) return;
    let p = state.off.peers.get(peer.idKey);
    if (!p) { p = {}; state.off.peers.set(peer.idKey, p); }
    Object.assign(p, { a: m.a, kid: m.kid, x: m.x, q: m.q, theirs: m.s, at: Date.now() });
    p.k = null;
    saveState();
    if (!p.mine) sendMbox(peer);
  }
  // Paarschlüssel: beide Zufallswerte, geordnet nach Identität
  async function pairKey(idKey, p) {
    const me = myKey();
    const a = b64u.dec(me < idKey ? p.mine : p.theirs);
    const b = b64u.dec(me < idKey ? p.theirs : p.mine);
    const base = await subtle.importKey('raw', concat(a, b), 'HKDF', false, ['deriveBits']);
    wipe(a, b);
    return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: state.room.pairSalt, info: enc.encode('cipher-off-pair-v6|' + state.room.roomId) }, base, 256));
  }
  async function offKey(pk, dh, ss, from, to, kid) {
    const ikm = concat(pk, dh, ss);
    const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    wipe(ikm);
    const bits = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: state.room.pairSalt, info: enc.encode('cipher-off-v6|' + from + '>' + to + '|' + kid) }, base, 256));
    const key = await subtle.importKey('raw', bits, 'AES-GCM', false, ['encrypt', 'decrypt']);
    wipe(bits);
    return key;
  }
  const offAad = (addr, kid, e, q) => enc.encode('cipher-off-v6|' + state.room.roomId + '|' + addr + '|' + kid + '|' + e + '|' + q);
  // Bekannte Geräte, die gerade nicht verbunden sind und ein Postfach gemeldet haben
  function offTargets() {
    if (!state.keep || !state.off) return [];
    const live = new Set([...state.peers.values()].filter((p) => p.ready).map((p) => p.idKey));
    const out = [];
    for (const [idKey, p] of state.off.peers) {
      if (live.has(idKey) || !p.a || !p.theirs || !p.mine || !p.x || !p.q) continue;
      if (state.blocked.has(idKey) || state.held.has(idKey) || state.revoked.has(idKey) || state.gone.has(idKey) || idKey === myKey() || isUBlocked(idKey)) continue;
      out.push([idKey, p]);
    }
    return out;
  }
  async function dropOff(idKey, p, body, isCall) {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return false;
    const e = await makeX();
    const dh = await x25519(e.xPriv, b64u.dec(p.x));
    const { cipherText, sharedSecret } = SXPQ.kem.encapsulate(b64u.dec(p.q));
    const pk = await pairKey(idKey, p);
    const key = await offKey(pk, dh, sharedSecret, myKey(), idKey, p.kid);
    wipe(pk, dh, sharedSecret);
    const qB = b64u.enc(cipherText);
    const iv = rand(12);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: offAad(p.a, p.kid, e.xB64, qB) }, key, pad({ ...body, ts: Date.now() })));
    const drop = { type: 'drop', to: p.a, data: { t: 'off', k: p.kid, e: e.xB64, q: qB, iv: b64u.enc(iv), ct: b64u.enc(ct) } };
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return false; // während des Verschlüsselns getrennt
    if (isCall) { drop.call = true; if (typeof body.w === 'string' && /^[0-9a-f]{32}$/.test(body.w)) drop.w = body.w; } // der Server weckt dann per VoIP-Push (Anrufanzeige) statt per stillem Push
    // Tage. Dateien höchstens 7 (big), selbstzerstörende Nachrichten höchstens 1.
    drop.keep = body.ttl ? 1 : state.offDays;
    drop.big = body.k === 'file' || body.k === 'fchunk'; // der Server richtet die Frist danach, nicht nach der Grösse
    state.ws.send(JSON.stringify(drop));
    return true;
  }
  function sendOff(body, targets, isCall) {
    const list = targets || offTargets();
    return Promise.all(list.map(([k, p]) => dropOff(k, p, body, isCall).catch(() => false)));
  }
  function offPeer(idKey) {
    const live = [...state.peers.values()].find((p) => p.ready && p.idKey === idKey);
    if (live) return live;
    let p = offPeers.get(idKey);
    if (!p) {
      const known = state.known.get(idKey);
      p = { id: 'off:' + idKey.slice(0, 24), idKey, nick: state.own.has(idKey) ? state.nick : known ? known.nick : 'Unknown', tag: '', ready: false };
      offPeers.set(idKey, p);
      const [xs, qs] = idKey.split('~');
      try { fingerprint(b64u.dec(xs), b64u.dec(qs)).then((fp) => { p.tag = fp.slice(0, 11); }); } catch {}
    }
    return p;
  }
  async function onOffItems(items) {
    if (!state.keep || !state.off || !Array.isArray(items)) return;
    // Lieferungen nacheinander: so gehört jede Speicherbestätigung zu genau einem Umschlag.
    const prev = onOffItems.chain;
    let free;
    const mine = onOffItems.chain = new Promise((r) => { free = r; });
    if (prev) await prev;
    try {
    const ack = [];
    let lost = 0;
    const waiting = onOffItems.wait || (onOffItems.wait = new Map());
    for (const it of items.slice(0, 1000)) {
      if (!it || typeof it.id !== 'string' || !/^[0-9a-f]{32}$/.test(it.id)) continue;
      if (offSeen.has(it.id)) { ack.push(it.id); continue; }
      if ([...waiting.values()].includes(it.id)) continue; // wartet noch auf die Speicherbestätigung
      let r;
      // Löschungen, die den gespeicherten Verlauf ändern, erst nach bestätigter Speicherung quittieren.
      onOffItems.seq = (onOffItems.seq || 0) + 1;
      const tok = onOffItems.tok = 'o' + onOffItems.seq; onOffItems.used = false;
      // Vorübergehender Fehler: nicht quittieren, der Server liefert es beim nächsten Verbinden wieder.
      try { r = await openOff(it.d); } catch { continue; } finally { onOffItems.tok = null; }
      if (onOffItems.used) { waiting.set(tok, it.id); continue; }
      offSeen.add(it.id);
      ack.push(it.id);
      if (r === false) lost += 1;
      if (state.moving) break; // Umzug: der Rest wird im neuen Raum gelesen (nicht quittiert)
    }
    if (lost) system([String(lost) + ' offline message(s) could not be read on this device and were discarded.'], true);
    if (ack.length && state.ws && state.ws.readyState === WebSocket.OPEN) state.ws.send(JSON.stringify({ type: 'mbox-ack', ids: ack }));
    } finally { free(); if (onOffItems.chain === mine) onOffItems.chain = null; }
  }
  async function openOff(d) {
    if (!d || d.t !== 'off' || typeof d.k !== 'string' || typeof d.e !== 'string' || typeof d.q !== 'string' || typeof d.iv !== 'string' || typeof d.ct !== 'string') return;
    const k = state.off.keys.find((x) => x.kid === d.k);
    if (!k) return false; // Schlüssel abgelaufen oder unbekannt: dauerhaft unlesbar
    const pk8 = b64u.dec(k.x);
    const priv = await subtle.importKey('pkcs8', pk8, { name: 'X25519' }, false, ['deriveBits']);
    wipe(pk8);
    // Ungültige Werte (Punkt kleiner Ordnung, falsche Längen, kaputtes Base64) sind dauerhaft unlesbar:
    // quittieren statt werfen, sonst bliebe der Umschlag vorne in der Warteschlange und blockierte das Postfach.
    let dh, ss, iv, ct;
    const qdk = b64u.dec(k.qdk);
    try {
      dh = await x25519(priv, b64u.dec(d.e));
      ss = SXPQ.kem.decapsulate(b64u.dec(d.q), qdk);
      iv = b64u.dec(d.iv);
      ct = b64u.dec(d.ct);
      if (iv.length !== 12 || ct.length < 16) throw new Error('len');
    } catch { if (dh) wipe(dh); if (ss) wipe(ss); return false; } finally { wipe(qdk); }
    const aad = offAad(state.off.addr, d.k, d.e, d.q);
    // Absender durch Probieren der Paarschlüssel finden: kein Absender-Hinweis im Klartext.
    let m = null, from = null;
    for (const [idKey, p] of state.off.peers) {
      if (!p.mine || !p.theirs) continue;
      const pk = await pairKey(idKey, p);
      const key = await offKey(pk, dh, ss, idKey, myKey(), d.k);
      wipe(pk);
      try { m = unpad(new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, ct))); from = idKey; break; } catch {}
    }
    wipe(dh, ss);
    if (!m) return false; // passt zu keinem Kontakt: dauerhaft unlesbar
    if (typeof m !== 'object' || !OFF_KINDS.has(m.k)) return;
    if (!Number.isFinite(m.ts) || Date.now() - m.ts > offMaxAge() || m.ts - Date.now() > 300000) return;
    if (m.ttl && Date.now() - m.ts > 25 * 3600 * 1000) return; // selbstzerstörend und ungelesen: höchstens 24 h
    if (state.blocked.has(from) || state.revoked.has(from) || state.gone.has(from)) return;
    // Vom Nutzer blockiert: nichts annehmen und auch nichts vermerken (ausser Admin-Meldungen, wie live).
    if (isUBlocked(from) && m.k !== 'adm' && m.k !== 'move' && m.k !== 'kicked') return;
    // Schon einmal geöffnet (der Server hat denselben Umschlag erneut eingespielt): nichts tun.
    // Erkennung am Einmal-Schlüssel e des Umschlags, gespeichert im Tresor, solange ein Umschlag gültig sein kann.
    // Vermerkt wird erst nach der Verarbeitung (bei Löschungen erst nach bestätigter Speicherung).
    if (!offIsNew(d.e, m.ts, from)) return;
    const mark = () => offMark(d.e, m.ts, from);
    if (m.k === 'call') {
      if (isUBlocked(from)) return;
      // Anruf, während dieses Gerät weg war. Läuft er noch, klingelt der Anrufer gleich direkt
      // (sobald wir verbunden sind); ist er vorbei, nur als verpasst vermerken.
      if (m.op === 'ring' && Date.now() - m.ts > RING_PUSH_MS) system(['Missed call from ', { b: offPeer(from).nick }, '.']);
      mark();
      return;
    }
    // Wirft die Verarbeitung, trotzdem vermerken: sonst käme derselbe Umschlag bei jeder Verbindung wieder.
    try { handleContent(offPeer(from), m); } catch {}
    if (onOffItems.used && onOffItems.tok) (onOffItems.marks || (onOffItems.marks = new Map())).set(onOffItems.tok, mark);
    else mark();
  }

  // ---------- Blockieren und Melden ----------
  // Blockieren wirkt nur auf diesem Gerät: An blockierte Kontakte geht nichts mehr (auch nicht über das
  // Postfach), ihre Nachrichten, Dateien und Anrufe werden verworfen. Melden öffnet den Tikho-Support-Chat
  // mit der gemeldeten Nachricht im Eingabefeld: Die Nutzerin entscheidet selbst, ob sie sie abschickt.
  function isUBlocked(k) {
    if (!state.ublock || !state.ublock.size) return false;
    for (const x of groupOf(k)) if (state.ublock.has(x)) return true;
    return false;
  }
  function setBlocked(k, on) {
    const who = nameOf(k);
    const g = groupOf(k);
    if (on) {
      // Alle verknüpften Geräte der Person: sonst löst ein Zweitgerät die Verknüpfung und ist wieder frei.
      for (const x of g) state.ublock.add(x);
      // Läuft ein Anruf oder klingelt es gerade mit dieser Person: sofort beenden.
      for (const [id, p] of state.peers) {
        if (!g.has(p.idKey)) continue;
        if (ring && ring.from === id) stopRing(false);
        if (call && call.members.has(id)) leaveMember(id);
      }
    } else {
      for (const x of g) state.ublock.delete(x);
      for (const p of state.peers.values()) if (g.has(p.idKey) && p.ready) sendMbox(p); // Postfach nachholen
    }
    saveState(); renderPeers(); updateBlockMenu();
    // Niemand mehr hier, der mich erreichen darf: Push- und Weckadressen in diesem Chat abmelden (sonst
    // könnte die blockierte Person das Gerät weiter wecken). Beim Entsperren wieder anmelden.
    if (offMuted()) mboxOff(); else if (!on) openMbox();
    system(on ? ['You blocked ', { b: who }, '. You no longer get their messages or calls, and nothing you send reaches them. They are not told.']
      : ['You unblocked ', { b: who }, '.']);
  }
  function userActions(li, k) {
    if (!state.keep || state.self || state.support || k === myKey() || state.own.has(k)) return;
    const on = isUBlocked(k);
    if (on) { li.classList.add('ublocked'); li.append(el('span', 'peer-sub peer-ublocked', 'Blocked by you')); }
    const row = el('div', 'adm-row');
    const b = el('button', 'adm-btn' + (on ? '' : ' danger'), on ? 'Unblock' : 'Block');
    b.type = 'button';
    b.addEventListener('click', (e) => {
      e.stopPropagation();
      if (!on && !confirm('Block ' + nameOf(k) + '? You will no longer get their messages or calls, and nothing you send reaches them.')) return;
      setBlocked(k, !on);
    });
    const r = el('button', 'adm-btn', 'Report');
    r.type = 'button';
    r.addEventListener('click', (e) => { e.stopPropagation(); report(k, null); });
    row.append(b, r);
    li.append(row);
  }
  // Einziger anderer Kontakt eines Zweierchats (für das Menü)
  function soleContact() {
    const ks = [...state.known.keys()].filter((k) => !state.own.has(k) && !state.gone.has(k) && !state.blocked.has(k));
    const g = new Set(ks.map((k) => [...groupOf(k)].sort()[0]));
    return g.size === 1 ? ks[0] : null;
  }
  function updateBlockMenu() {
    const b = $('block-btn'), r = $('report-btn');
    if (!b || !r) return;
    const k = state.keep && !state.self && !state.support ? soleContact() : null;
    b.hidden = r.hidden = !k;
    if (!k) return;
    b.querySelector('.menu-label').textContent = isUBlocked(k) ? 'Unblock ' + nameOf(k) : 'Block ' + nameOf(k);
    r.querySelector('.menu-label').textContent = 'Report ' + nameOf(k);
  }
  function report(k, wrap) {
    if (!state.keep || state.self || state.support) return;
    const who = nameOf(k);
    let t = 'Report about ' + who + ' (safety code ' + ((state.peers && [...state.peers.values()].find((p) => p.idKey === k) || {}).tag || 'unknown') + ')';
    if (wrap) {
      const tx = wrap.querySelector('.text:not(.media):not(.deleted)');
      const when = new Date(Number(wrap.dataset.at) || Date.now()).toISOString().slice(0, 16).replace('T', ' ');
      t += '\nMessage from ' + when + ' UTC:\n"' + (tx ? tx.textContent.slice(0, 1200) : '[photo, file or voice message]') + '"';
    }
    t += '\nWhat happened: ';
    toParent({ type: 'report', text: t });
    if (!isUBlocked(k) && confirm('Also block ' + who + '? You will no longer get their messages or calls.')) setBlocked(k, true);
  }

  // ---------- Gruppen-Admins ----------
  // Wer den Chat angelegt hat, ist Admin und kann weitere Admins ernennen. Admins können Mitglieder
  // entfernen. Der Server weiss nicht, wer wer ist, und kann niemanden hinauswerfen. Darum zieht die
  // Gruppe beim Entfernen in einen neuen Raum um: Der Admin legt ihn an, meldet für jedes verbleibende
  // Gerät den Hash eines neuen Zugangsschlüssels an und schickt Raumgeheimnis und Schlüssel Ende-zu-Ende
  // (live oder über das Postfach) an genau diese Geräte. Die entfernte Person kennt nur den alten Raum.
  // Andere Geräte nehmen Admin-Änderungen und Umzüge nur von Identitäten an, die sie selbst als Admin führen.
  function isAdmin(k) {
    for (const x of groupOf(k)) if (state.admins.has(x)) return true;
    return false;
  }
  const amAdmin = () => state.keep && !state.self && !state.support && !state.kicked && !state.admVotes && isAdmin(myKey());
  function nameOf(k) {
    if (k === myKey()) return 'You';
    if (state.own.has(k)) return 'your other device';
    const kn = state.known.get(k);
    return (kn && kn.nick) || groupNick(k) || 'Someone';
  }
  function sendAdm(peer) {
    // Eine noch vorläufige Liste melde ich nicht weiter, sonst zählt sie bei anderen Neuen als eigene Stimme.
    if (state.keep && !state.self && state.admins.size && !state.admVotes && !state.blocked.has(peer.idKey)) sendTo(peer, { k: 'adm', list: [...state.admins] });
  }
  async function broadcastAdm() {
    const body = { k: 'adm', list: [...state.admins] };
    await Promise.all([...readyPeers().map((p) => sendTo(p, body)), sendOff(body)]);
  }
  function onAdm(peer, m) {
    if (!state.keep || state.self || state.kicked || !Array.isArray(m.list)) return;
    const list = [...new Set(m.list.filter(isIdKey))].slice(0, 32);
    if (!list.length) return;
    if (!state.admVotes && list.length === state.admins.size && list.every((k) => state.admins.has(k))) return;
    if (!state.admins.size || state.admVotes) {
      // Neu in der Gruppe (oder die übernommene Liste ist noch vorläufig): Jedes Mitglied meldet die Liste, die es
      // kennt. Es gilt die Liste, die die meisten Personen melden; bei Gleichstand gilt niemand als Admin.
      // So kann ein einzelnes Mitglied sich nicht bei Neuen als Admin ausgeben, solange die anderen widersprechen.
      if (!state.admVotes) {
        if (!list.some((k) => groupOf(peer.idKey).has(k))) return; // erste Liste: nur von jemandem, der selbst darin steht
        state.admVotes = new Map();
        state.admSince = Date.now();
      }
      // Stimme je Identität speichern, gezählt wird je Person (Gerätegruppe) zum Zeitpunkt der Auszählung,
      // damit ein Gerät, das vor dem Verknüpfen abgestimmt hat, nicht doppelt zählt. Höchstens 64 Stimmen.
      if (!state.admVotes.has(peer.idKey) && state.admVotes.size >= 64) return;
      state.admVotes.set(peer.idKey, [...list].sort().join(','));
      const ranked = admCheck();
      if (ranked && ranked.length > 1 && !state.admWarned) {
        state.admWarned = true;
        const tie = ranked[0][1] === ranked[1][1];
        system(['Members report different group admins. Until most members agree, ' + (tie ? 'nobody' : 'only the admins most members report') + ' can remove or move anyone here.'], true);
      }
      return;
    }
    if (!isAdmin(peer.idKey)) {
      if (!state.admWarned) {
        state.admWarned = true;
        system([{ b: peer.nick || 'A participant' }, ' reports different group admins. Only an admin can change the admins, so this report was ignored.'], true);
      }
      return;
    }
    const added = list.filter((k) => !state.admins.has(k));
    state.admins = new Set(list);
    saveState(); renderPeers();
    // Weitermelden: Wer neu ist und noch abstimmt, erfährt die Änderung so auch von den anderen, nicht nur vom Admin.
    for (const p of readyPeers()) if (p.idKey !== peer.idKey) sendAdm(p);
    for (const k of added) if (k !== myKey() && !state.own.has(k)) system([{ b: nameOf(k) }, ' is now a group admin.']);
    if (added.includes(myKey())) system([{ b: peer.nick || 'An admin' }, ' made you a group admin.']);
  }
  // Personen (Gerätegruppen) ausser mir: Admin-Aktionen gibt es nur in Gruppen, nicht im Zweierchat.
  function otherPeople() {
    const g = new Set();
    for (const k of state.known.keys()) if (!state.own.has(k) && !state.blocked.has(k) && !state.gone.has(k)) g.add([...groupOf(k)].sort()[0]);
    return g.size;
  }
  function adminActions(li, k) {
    if (!amAdmin() || k === myKey() || state.own.has(k) || state.moving || otherPeople() < 2) return;
    const row = el('div', 'adm-row');
    if (!isAdmin(k)) {
      const mk = el('button', 'adm-btn', 'Make admin');
      mk.type = 'button';
      mk.addEventListener('click', async (e) => {
        e.stopPropagation();
        if (!confirm('Make ' + nameOf(k) + ' a group admin? Admins can remove members and appoint other admins.')) return;
        state.admins.add(k);
        saveState(); renderPeers();
        system([{ b: nameOf(k) }, ' is now a group admin.']);
        await broadcastAdm();
      });
      row.append(mk);
    }
    const rm = el('button', 'adm-btn danger', 'Remove');
    rm.type = 'button';
    rm.addEventListener('click', (e) => {
      e.stopPropagation();
      if (!confirm('Remove ' + nameOf(k) + ' from this group? The group moves to a new encrypted room that ' + nameOf(k) + ' cannot enter. This cannot be undone; to bring them back, invite them again.')) return;
      removeMember(k);
    });
    row.append(rm);
    li.append(row);
  }
  const credHash = async (c) => hex(await sha256(enc.encode('sx-cred|' + c)));
  // Neuen Raum anlegen und die Zugänge der Mitglieder anmelden (eigene, kurze Verbindung).
  function openNewRoom(room, cred, hs) {
    return new Promise((res, rej) => {
      const proto = NATIVE || location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(proto + '//' + SERVER_HOST + '/ws');
      const done = (ok) => { clearTimeout(t); ws.onclose = null; try { ws.close(1000); } catch {} if (ok) res(); else rej(new Error('room')); };
      const t = setTimeout(() => done(false), 15000);
      ws.onopen = () => ws.send(JSON.stringify({ type: 'join', token: room.joinToken, cred, keep: true }));
      ws.onmessage = (ev) => {
        let m; try { m = JSON.parse(ev.data); } catch { return; }
        if (m.type === 'welcome') { if (Array.isArray(m.peers) && m.peers.length) return done(false); ws.send(JSON.stringify({ type: 'creds', hs })); }
        else if (m.type === 'creds') done(m.ok === true);
      };
      ws.onclose = () => done(false);
    });
  }
  async function removeMember(k) {
    if (!amAdmin() || state.moving) return;
    const out = groupOf(k); // alle Geräte dieser Person
    if (out.has(myKey()) || [...out].some((x) => state.own.has(x))) return;
    const who = nameOf(k);
    state.moving = true;
    renderPeers();
    system(['Removing ', { b: who }, ' …']);
    try {
      // Alle bekannten Geräte (auch eigene weitere) ausser denen der entfernten Person
      const ids = new Set([...state.known.keys(), ...state.own.keys(), ...state.off.peers.keys()]);
      ids.delete(myKey());
      for (const x of [...ids]) if (out.has(x) || state.blocked.has(x) || state.revoked.has(x) || state.gone.has(x)) ids.delete(x);
      const secret = rand(32);
      const room = await deriveRoom(secret, '');
      const myCred = hex(rand(32));
      const creds = new Map([...ids].map((x) => [x, hex(rand(32))]));
      await openNewRoom(room, myCred, await Promise.all([...creds.values()].map(credHash)));
      const s = b64u.enc(secret);
      wipe(secret);
      const admins = [...state.admins].filter((x) => !out.has(x));
      const live = new Map(readyPeers().map((p) => [p.idKey, p]));
      const offs = new Map(offTargets());
      let missed = 0;
      for (const [x, c] of creds) {
        const body = { k: 'move', s, c, rm: [...out], adm: admins, who };
        if (live.has(x)) await sendTo(live.get(x), body);
        else if (offs.has(x)) await sendOff(body, [[x, offs.get(x)]]);
        else missed++;
      }
      for (const x of out) {
        if (live.has(x)) await sendTo(live.get(x), { k: 'kicked' });
        else if (offs.has(x)) await sendOff({ k: 'kicked' }, [[x, offs.get(x)]]);
      }
      if (missed) toast(missed + ' device(s) could not be reached and need a new invitation.', 6000);
      mboxOff();
      toParent({ type: 'move', s, c: myCred, rm: [...out], adm: admins, by: 'You', who });
    } catch {
      state.moving = false;
      renderPeers();
      system(['Could not remove ', { b: who }, '. Check the connection and try again.'], true);
    }
  }
  // Stimmen auszählen (je Person; blockierte, widerrufene, gegangene Identitäten zählen nicht) und, wenn entschieden,
  // die Abstimmung beenden: zwei Personen stimmen überein und niemand widerspricht, oder nach 24 h die Liste,
  // die klar vorne liegt (auch gegen eine Gegenstimme: sonst hielte ein einzelnes Mitglied sie für immer offen).
  function admCount() {
    const byPerson = new Map();
    for (const [k, l] of state.admVotes) {
      if (state.blocked.has(k) || state.revoked.has(k) || state.gone.has(k) || isUBlocked(k)) continue;
      byPerson.set([...groupOf(k)].sort()[0], l);
    }
    const tally = new Map();
    for (const l of byPerson.values()) tally.set(l, (tally.get(l) || 0) + 1);
    return [...tally].sort((a, b) => b[1] - a[1]);
  }
  function admCheck() {
    if (!state.admVotes) { runAdmPending(); return null; }
    const ranked = admCount();
    const tie = !ranked.length || (ranked.length > 1 && ranked[0][1] === ranked[1][1]);
    state.admins = tie ? new Set() : new Set(ranked[0][0].split(','));
    if (!tie && ((ranked.length === 1 && ranked[0][1] >= 2) || Date.now() - state.admSince > 864e5)) { state.admVotes = null; state.admSince = 0; }
    saveState(); renderPeers();
    if (!state.admVotes) runAdmPending();
    return ranked;
  }
  // Admin-Befehl vormerken, solange die Admin-Liste vorläufig ist oder der Absender nach einer Neuverbindung
  // pausiert ist. Je Absender und Art nur der letzte, höchstens 32, gespeichert im Tresor. Während der Abstimmung
  // nur von jemandem, den mindestens eine gemeldete Liste als Admin nennt.
  function admHold(peer, kind, m) {
    const held = state.held.has(peer.idKey);
    if (!state.admVotes && !held) return false;
    if (!held) {
      const g = groupOf(peer.idKey);
      if (![...state.admVotes.values()].some((l) => l.split(',').some((k) => g.has(k)))) return true;
    }
    const c = cleanAdmCmd({ k: peer.idKey, nick: peer.nick || '', kind, m });
    if (!c) return true;
    if (!state.admPending) state.admPending = new Map();
    const id = kind + ':' + peer.idKey;
    if (state.admPending.size < 32 || state.admPending.has(id)) state.admPending.set(id, c);
    if (held && !(state.heldNote || (state.heldNote = new Set())).has(peer.idKey)) {
      state.heldNote.add(peer.idKey);
      system([{ b: peer.nick || 'A participant' }, ' changed the group. This applies once you confirm their reconnection under Participants.'], true);
    }
    saveState();
    return true;
  }
  function cleanAdmCmd(x) {
    if (!x || typeof x !== 'object' || !isIdKey(x.k) || !['adm', 'move', 'kicked'].includes(x.kind)) return null;
    const ids = (a, n) => (Array.isArray(a) ? a.filter(isIdKey).slice(0, n) : []);
    const nick = typeof x.nick === 'string' ? cleanName(x.nick) : '';
    const m = x.m;
    if (x.kind === 'kicked') return { k: x.k, nick, kind: 'kicked', m: null };
    if (!m || typeof m !== 'object') return null;
    if (x.kind === 'adm') { const list = ids(m.list, 32); return list.length ? { k: x.k, nick, kind: 'adm', m: { list } } : null; }
    if (typeof m.s !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(m.s) || typeof m.c !== 'string' || !/^[0-9a-f]{64}$/.test(m.c)) return null;
    return { k: x.k, nick, kind: 'move', m: { s: m.s, c: m.c, rm: ids(m.rm, 16), adm: ids(m.adm, 32), who: typeof m.who === 'string' ? cleanName(m.who) : '' } };
  }
  function runAdmPending() {
    const all = state.admPending;
    if (!all || state.admVotes) return;
    state.admPending = null;
    let keep = null;
    for (const [id, p] of all) {
      if (state.kicked || state.moving) break;
      const key = p.k;
      if (state.held.has(key)) { (keep || (keep = new Map())).set(id, p); continue; }
      if (state.blocked.has(key) || state.revoked.has(key) || state.gone.has(key) || isUBlocked(key)) continue;
      const peer = { idKey: key, nick: p.nick };
      if (p.kind === 'adm') { onAdm(peer, p.m); continue; }
      if (!isAdmin(key)) continue;
      if (p.kind === 'move') onMove(peer, p.m); else onKicked(peer);
    }
    if (keep && !state.kicked && !state.moving) state.admPending = keep;
    saveState();
  }
  function onMove(peer, m) {
    if (!state.keep || state.self || state.kicked || state.moving) return;
    if (admHold(peer, 'move', m) || !isAdmin(peer.idKey)) return;
    if (typeof m.s !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(m.s) || typeof m.c !== 'string' || !/^[0-9a-f]{64}$/.test(m.c)) return;
    const rm = Array.isArray(m.rm) ? m.rm.filter(isIdKey).slice(0, 16) : [];
    if (rm.includes(myKey())) return;
    const adm = Array.isArray(m.adm) ? m.adm.filter(isIdKey).slice(0, 32) : [];
    state.moving = true;
    mboxOff();
    toParent({ type: 'move', s: m.s, c: m.c, rm, adm: adm.length ? adm : [...state.admins], by: peer.nick || 'An admin', who: typeof m.who === 'string' ? cleanName(m.who) : '' });
  }
  // Vor dem Umzug (oder nach dem Entfernen): im alten Raum keine Push- und Weckadressen dieses Geräts zurücklassen.
  function mboxOff() {
    try { if (state.ws && state.ws.readyState === WebSocket.OPEN) state.ws.send('{"type":"mbox-off"}'); } catch {}
  }
  function onKicked(peer) {
    if (!state.keep || state.self || state.kicked) return;
    if (admHold(peer, 'kicked', null) || !isAdmin(peer.idKey)) return;
    state.kicked = true;
    mboxOff();
    toParent({ type: 'kicked', by: peer.nick || 'An admin' });
    system([{ b: peer.nick || 'An admin' }, ' removed you from this group.'], true);
    kickedView();
  }
  // Entfernt: keine Verbindung mehr, nur noch der gespeicherte Verlauf.
  function kickedView() {
    state.closing = true;
    try { if (state.ws) { state.ws.onclose = null; state.ws.close(1000); } } catch {}
    for (const id of [...state.peers.keys()]) dropPeer(id, true);
    setStatus('removed from the group', false);
    for (const id of ['text', 'send-btn', 'invite-btn', 'attach-btn', 'mic-btn', 'call-btn', 'video-btn']) { const n = $(id); if (n) n.disabled = true; }
    $('text').placeholder = 'You were removed from this group';
    if (!kickedView.said) { kickedView.said = true; system(['You were removed from this group. You can read the earlier messages on this device, but you cannot send or receive new ones.']); }
  }

  // ---------- Antworten, Reaktionen, Löschen ----------
  // Jede Nachricht trägt eine zufällige ID (128 Bit). Antworten zitieren mit Name und Ausschnitt
  // (vom Absender mitgeschickt), Reaktionen und Löschen beziehen sich auf die ID.
  // Löschen für alle darf nur, wer die Nachricht geschickt hat (bzw. eigene Geräte).
  const MID_RE = /^[0-9a-f]{32}$/;
  const REACTS = ['👍', '❤️', '😂', '😮', '😢', '🙏'];
  let replyTo = null;
  let sheetFor = null;
  // Mit owner nur die Nachricht genau dieses Absenders: Eine von jemand anderem schon benutzte ID verdrängt nichts.
  // Absender einer Nachricht über Geräte hinweg: lokal heisst eigenes «me», im Protokoll steht die Identität.
  const ownerOut = (o) => (o === 'me' ? myKey() : o);
  const ownerIn = (o) => (o === myKey() || state.own.has(o) ? 'me' : o);
  function findMsg(id, owner) {
    if (typeof id !== 'string' || !MID_RE.test(id)) return null;
    const sel = '.msg[data-mid="' + id + '"]';
    if (!owner) return $('messages').querySelector(sel);
    const all = [...$('messages').querySelectorAll(sel)];
    const hit = all.find((w) => w.dataset.owner === owner);
    if (hit || owner === 'me') return hit || null;
    // Der Absender hat die Nachricht auf einem anderen seiner verknüpften Geräte geschrieben.
    const g = groupOf(owner);
    return all.find((w) => g.has(w.dataset.owner)) || null;
  }
  function msgSnippet(wrap) {
    const t = wrap.querySelector('.text:not(.media):not(.deleted)');
    if (t) return t.textContent.slice(0, 120);
    return wrap.dataset.kind === 'image' ? 'Photo' : wrap.dataset.kind === 'audio' ? 'Voice message' : 'File';
  }
  function cleanRe(re) {
    if (!re || typeof re !== 'object' || !MID_RE.test(re.id) || typeof re.text !== 'string') return null;
    if ($('messages').querySelector('.msg[data-gone="' + re.id + '"]')) return { id: re.id, nick: '', text: 'Message deleted' };
    const own = isIdKey(re.o) ? findMsg(re.id, ownerIn(re.o)) : findMsg(re.id);
    const o = isIdKey(re.o) ? re.o : undefined;
    if (own) return { id: re.id, o, nick: own.dataset.nick || '', text: own.dataset.ttl ? 'Disappearing message' : msgSnippet(own).slice(0, 120) };
    return { id: re.id, o, nick: typeof re.nick === 'string' ? re.nick.slice(0, 40) : '', text: re.text.slice(0, 120) };
  }
  function quoteNode(re) {
    const q = el('button', 'quote');
    q.type = 'button';
    q.append(el('span', 'quote-who', re.nick), el('span', 'quote-text', re.text));
    q.addEventListener('click', () => {
      const t = re.o ? findMsg(re.id, ownerIn(re.o)) : findMsg(re.id);
      if (!t) { toast('That message is gone.'); return; }
      t.scrollIntoView({ block: 'center', behavior: 'smooth' });
      t.classList.remove('flash');
      void t.offsetWidth;
      t.classList.add('flash');
    });
    return q;
  }
  function readyPeers() {
    return [...state.peers.values()].filter((p) => p.ready && !state.blocked.has(p.idKey) && !state.held.has(p.idKey) && !isUBlocked(p.idKey));
  }
  function setReply(wrap) {
    // Verschwindende Nachrichten nicht als Zitattext weitergeben, sonst überleben sie im Verlauf.
    replyTo = { id: wrap.dataset.mid, own: wrap.dataset.owner || '', nick: wrap.dataset.nick || '', text: wrap.dataset.ttl ? 'Disappearing message' : msgSnippet(wrap) };
    $('reply-who').textContent = 'Reply to ' + replyTo.nick;
    $('reply-snip').textContent = replyTo.text;
    $('reply-bar').hidden = false;
    $('text').focus();
  }
  function clearReply() { replyTo = null; $('reply-bar').hidden = true; }

  function renderReacts(wrap) {
    const box = wrap.querySelector('.reacts');
    if (!box) return;
    box.replaceChildren();
    const count = new Map();
    for (const e of (wrap._reacts || new Map()).values()) count.set(e, (count.get(e) || 0) + 1);
    const mine = wrap._reacts && wrap._reacts.get('me');
    for (const [e, n] of count) box.append(el('span', 'react-chip' + (e === mine ? ' mine' : ''), n > 1 ? e + ' ' + n : e));
    box.classList.toggle('has', count.size > 0);
  }
  function applyReact(wrap, who, e) {
    if (!replaying && wrap.dataset.hist === '1' && wrap.dataset.mid) toParent({ type: 'hist-react', mid: wrap.dataset.mid, owner: wrap.dataset.owner, who, e: e || '' });
    if (!wrap._reacts) wrap._reacts = new Map();
    if (e) wrap._reacts.set(who, e); else wrap._reacts.delete(who);
    renderReacts(wrap);
  }
  function applyDelete(wrap, forMe) {
    if (!replaying && wrap.dataset.hist === '1' && wrap.dataset.mid) {
      const tok = !forMe && typeof onOffItems === 'function' ? onOffItems.tok : null; // gerade aus dem Postfach?
      if (tok) onOffItems.used = true;
      toParent({ type: 'hist-del', mid: wrap.dataset.mid, owner: wrap.dataset.owner, gone: !!forMe, confirm: tok || undefined });
    }
    dropMedia(wrap);
    if (forMe) { wrap.replaceChildren(); wrap.remove(); sweepExpired(); refreshPreview(); return; }
    wrap.replaceChildren(el('div', 'text deleted', 'Message deleted'));
    wrap.classList.add('is-deleted');
    wrap.dataset.gone = wrap.dataset.mid || '';
    delete wrap.dataset.mid;
    wrap._reacts = null;
    refreshPreview();
  }
  // Vorschau in der Chatliste nach Löschen oder Ablauf neu setzen, damit kein alter Text stehen bleibt.
  function refreshPreview() {
    if (replaying) return;
    const last = [...$('messages').querySelectorAll('.msg')].pop();
    if (!last) { toParent({ type: 'preview', p: { t: '', reset: true } }); return; }
    const t = last.classList.contains('is-deleted') ? 'Message deleted' : last.dataset.ttl ? 'Disappearing message' : msgSnippet(last).replace(/\s+/g, ' ').slice(0, 90);
    toParent({ type: 'preview', p: { t, mine: last.dataset.owner === 'me', eph: !!last.dataset.ttl, reset: true, ts: Number(last.dataset.at) || 0 } });
  }
  function onMsgAction(peer, m, own) {
    const who = own ? 'me' : peer.idKey;
    // Löschen nur die eigene Nachricht des Absenders; Reaktionen auf die Nachricht des genannten Absenders
    // (ältere Versionen nennen keinen: dann die erste mit dieser ID).
    const target = m.k === 'del' ? findMsg(m.id, who) : isIdKey(m.o) ? findMsg(m.id, ownerIn(m.o)) : findMsg(m.id);
    // Ältere, gerade nicht gezeigte Nachricht: im gespeicherten Verlauf löschen (nur vom selben Absender).
    if (!target) {
      if (m.k === 'del' && MID_RE.test(m.id) && !replaying) {
        // Original kommt vielleicht erst später (z. B. Postfach): Löschung merken, damit es dann nicht erscheint.
        const tombs = onMsgAction.tomb || (onMsgAction.tomb = new Set());
        if (tombs.size >= 20000) tombs.delete(tombs.values().next().value); // im Speicher begrenzt
        tombs.add(who + '|' + m.id);
        const tok = typeof onOffItems === 'function' ? onOffItems.tok : null; // gerade aus dem Postfach?
        if (tok) onOffItems.used = true;
        toParent({ type: 'hist-del', mid: m.id, owner: who, confirm: tok || undefined });
      }
      return;
    }
    if (m.k === 'react') {
      const e = m.e === '' ? '' : REACTS.includes(m.e) ? m.e : null;
      if (e !== null) applyReact(target, who, e);
    } else if (m.k === 'del' && target.dataset.owner === who) {
      // Auch in dieser Sitzung vormerken: eine zweite Zustellung des Originals bringt es nicht zurück.
      if (MID_RE.test(m.id)) (onMsgAction.tomb || (onMsgAction.tomb = new Set())).add(who + '|' + m.id);
      applyDelete(target);
    }
  }

  // Lange drücken oder Rechtsklick: Aktionsblatt. Nach rechts wischen: antworten.
  function gestures(wrap) {
    const bubble = () => wrap.querySelector('.text');
    wrap.addEventListener('contextmenu', (e) => { if (!wrap.dataset.mid) return; e.preventDefault(); openSheet(wrap); });
    let t = null, x0 = 0, y0 = 0, id = null, dx = 0, drag = false;
    wrap.addEventListener('pointerdown', (e) => {
      if (e.pointerType === 'mouse' || !wrap.dataset.mid || e.target.closest('button, a, audio, img')) return;
      id = e.pointerId; x0 = e.clientX; y0 = e.clientY; dx = 0; drag = false;
      t = setTimeout(() => { t = null; id = null; wrap.classList.add('pressed'); openSheet(wrap); }, 450);
    });
    wrap.addEventListener('pointermove', (e) => {
      if (e.pointerId !== id) return;
      const mx = e.clientX - x0, my = e.clientY - y0;
      if (Math.abs(mx) > 8 || Math.abs(my) > 8) { clearTimeout(t); t = null; }
      if (!drag) {
        if (Math.abs(my) > 10) { id = null; return; }
        if (mx < 12) return;
        drag = true;
      }
      dx = Math.max(0, Math.min(80, mx));
      const b = bubble();
      if (b) { b.style.transition = 'none'; b.style.transform = 'translateX(' + dx + 'px)'; }
      wrap.classList.toggle('reply-armed', dx >= 60);
    });
    const end = (e) => {
      if (e.pointerId !== id) return;
      clearTimeout(t); t = null; id = null;
      const b = bubble();
      if (b) { b.style.transition = ''; b.style.transform = ''; }
      if (drag && dx >= 60 && wrap.dataset.mid) setReply(wrap);
      wrap.classList.remove('reply-armed');
      drag = false;
    };
    wrap.addEventListener('pointerup', end);
    wrap.addEventListener('pointercancel', end);
  }
  function openSheet(wrap) {
    if (!wrap.isConnected || !wrap.dataset.mid) return;
    sheetFor = wrap;
    const row = $('react-row');
    row.replaceChildren();
    const mine = wrap._reacts && wrap._reacts.get('me');
    for (const e of REACTS) {
      const b = el('button', 'react-btn' + (e === mine ? ' on' : ''), e);
      b.type = 'button';
      b.setAttribute('aria-pressed', String(e === mine));
      b.addEventListener('click', () => { react(wrap, e === mine ? '' : e); closeSheet(); });
      row.append(b);
    }
    $('ms-copy').hidden = !wrap.querySelector('.text:not(.media):not(.deleted)');
    $('ms-del-all').hidden = wrap.dataset.owner !== 'me';
    $('ms-report').hidden = !state.keep || state.self || state.support || !isIdKey(wrap.dataset.owner) || state.own.has(wrap.dataset.owner);
    $('msg-sheet').hidden = false;
    $('msg-backdrop').hidden = false;
  }
  function closeSheet() {
    $('msg-sheet').hidden = true;
    $('attach-sheet').hidden = true;
    $('msg-backdrop').hidden = true;
    if (sheetFor) sheetFor.classList.remove('pressed');
    sheetFor = null;
  }
  function react(wrap, e) {
    applyReact(wrap, 'me', e);
    const id = wrap.dataset.mid;
    const o = ownerOut(wrap.dataset.owner || '');
    const body = isIdKey(o) ? { k: 'react', id, e, o } : { k: 'react', id, e };
    for (const p of readyPeers()) sendTo(p, body);
    sendOff(body);
  }
  function bindMsgSheet() {
    $('msg-backdrop').addEventListener('click', closeSheet);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && (!$('msg-sheet').hidden || !$('attach-sheet').hidden)) closeSheet(); });
    $('ms-reply').addEventListener('click', () => { const w = sheetFor; closeSheet(); if (w) setReply(w); });
    $('ms-copy').addEventListener('click', () => {
      const w = sheetFor; closeSheet();
      const t = w && w.querySelector('.text:not(.media)');
      if (t && navigator.clipboard) navigator.clipboard.writeText(t.textContent).then(() => toast('Copied.'), () => {});
    });
    $('ms-del-all').addEventListener('click', async () => {
      const w = sheetFor; closeSheet();
      if (!w || w.dataset.owner !== 'me') return;
      const id = w.dataset.mid;
      // Ohne Verbindung erreicht die Löschung niemanden: nicht so tun, als ob.
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) { toast('Not connected. The message was not deleted for others. Try again when connected.'); return; }
      // Erst lokal löschen, wenn die Löschung tatsächlich übergeben wurde.
      const live = await Promise.all(readyPeers().map((p) => sendTo(p, { k: 'del', id })));
      const off = await sendOff({ k: 'del', id });
      const all = live.concat(off);
      const sent = all.filter((r) => r === true).length;
      if (!all.length && !state.self) { toast('Nobody could be reached. The message was not deleted for others.'); return; }
      if (all.length && !sent) { toast('Connection lost. The message was not deleted for others. Try again when connected.'); return; }
      // Nur teilweise angekommen: Nachricht stehen lassen, damit «Delete for everyone» wiederholt werden kann.
      if (sent < all.length) { toast('Not every device could be reached. The message is still here: try «Delete for everyone» again when connected.'); return; }
      applyDelete(w);
    });
    $('ms-del-me').addEventListener('click', () => { const w = sheetFor; closeSheet(); if (w) applyDelete(w, true); });
    $('ms-report').addEventListener('click', () => { const w = sheetFor; closeSheet(); if (w && isIdKey(w.dataset.owner)) report(w.dataset.owner, w); });
    $('reply-cancel').addEventListener('click', clearReply);
  }

  // Gelesen = mindestens zur Hälfte auf dem Bildschirm, während die App im Vordergrund ist.
  // Ein versteckter Chat-Rahmen zählt als nicht sichtbar. Ungelesenes verschwindet spätestens nach 24 h.
  const UNREAD_MAX_MS = 24 * 3600 * 1000;
  const inView = new Set();
  const readObs = 'IntersectionObserver' in window ? new IntersectionObserver((entries) => {
    for (const e of entries) { if (e.isIntersecting && e.intersectionRatio >= 0.5) inView.add(e.target); else inView.delete(e.target); }
    markRead();
  }, { threshold: [0, 0.5, 1] }) : null;
  function watchRead(m) {
    if (readObs) readObs.observe(m);
    else { m.dataset.end = String(Date.now() + Number(m.dataset.ttl) * 1000); }
  }
  function markRead() {
    if (document.visibilityState !== 'visible' || document.documentElement.classList.contains('veiled') || document.body.classList.contains('veiled')) return;
    for (const m of inView) {
      if (!m.isConnected) { inView.delete(m); continue; }
      if (!m.dataset.end) m.dataset.end = String(Date.now() + Number(m.dataset.ttl) * 1000);
      inView.delete(m);
      if (readObs) readObs.unobserve(m);
    }
    sweepExpired();
  }
  document.addEventListener('visibilitychange', markRead);
  addEventListener('focus', markRead);

  // Ablauf nach Zeitstempel, nicht nach laufendem Timer: stimmt auch nach dem Hintergrund.
  function sweepExpired() {
    const now = Date.now();
    const fmt = (sec) => (sec >= 3600 ? Math.ceil(sec / 3600) + ' h' : sec >= 60 ? Math.ceil(sec / 60) + ' min' : sec + ' s');
    let expired = false;
    for (const m of document.querySelectorAll('.msg[data-ttl]')) {
      const end = m.dataset.end ? Number(m.dataset.end) : Number(m.dataset.max);
      const left = Math.max(0, Math.round((end - now) / 1000));
      if (left <= 0) { inView.delete(m); if (readObs) readObs.unobserve(m); dropMedia(m); m.replaceChildren(); m.remove(); expired = true; continue; }
      const t = m.querySelector('.ttl');
      if (!t) continue;
      t.textContent = m.dataset.end ? fmt(left) : fmt(Number(m.dataset.ttl)) + ' after reading';
      t.classList.toggle('running', !!m.dataset.end);
    }
    // Zeittrenner ohne Nachricht danach entfernen
    for (const s of document.querySelectorAll('.day-sep')) {
      const n = s.nextElementSibling;
      if (!n || n.classList.contains('day-sep')) s.remove();
    }
    if (expired) refreshPreview();
  }

  // ---------- Bilder und Dateien ----------
  // Über die bestehende Ratchet: jede Datei in Stücken zu 28 KB, jedes Stück pro Empfänger einzeln
  // versiegelt wie eine Textnachricht. Am Ende prüft der Empfänger die SHA-256 der ganzen Datei.
  // Bilder werden vor dem Senden neu kodiert (JPEG, max. 2048 px): damit fallen EXIF, Standort und
  // Kameradaten weg. Andere Dateien lassen sich nur herunterladen, nie in der App öffnen.
  // Mit «Keep history» legt die Chat-Liste empfangene Dateien verschlüsselt im Tresor ab, sonst nur im Arbeitsspeicher.
  const FILE_MAX = 10 * 1024 * 1024;
  const OFF_FILE_MAX = 5 * 1024 * 1024; // ins Postfach (12 MB) passt so eine Datei verschlüsselt sicher
  const CHUNK = 28 * 1024;
  const IN_MAX_PER_PEER = 3;
  const IN_MAX_BYTES = 40 * 1024 * 1024;
  const IN_TIMEOUT_MS = 10 * 60 * 1000;
  const incoming = new Map(); // peer.id + '|' + id -> Übertragung
  const mediaUrls = new WeakMap(); // Nachricht -> blob:-URL (wird beim Ablauf widerrufen)
  // Sendetakt: der Server erlaubt 15 Nachrichten pro Sekunde; Dateien nutzen höchstens 10.
  let paceNext = 0;
  async function pace() {
    const now = Date.now();
    const at = Math.max(now, paceNext);
    paceNext = at + 100;
    if (at > now) await new Promise((r) => setTimeout(r, at - now));
  }
  function cleanFileName(n) {
    const s = String(n || '').normalize('NFC').replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, '')
      .replace(/[\\/:*?"<>|]/g, '_').replace(/^\.+/, '').trim().slice(0, 120);
    return s || 'file';
  }
  function fmtSize(b) {
    return b >= 1048576 ? (b / 1048576).toFixed(1) + ' MB' : b >= 1024 ? Math.round(b / 1024) + ' KB' : b + ' B';
  }
  // Nur echte JPEG-Bilder werden angezeigt (Prüfung der Dateisignatur, nicht des Namens). Tikho verschickt Fotos immer
  // als JPEG; alles andere kommt als Datei zum Herunterladen, damit kein weiterer Bild-Decoder ohne Klick läuft.
  function imageType(b) {
    if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
    return null;
  }
  async function prepareImage(file) {
    let bmp;
    try { bmp = await createImageBitmap(file, { imageOrientation: 'from-image' }); } catch { return null; }
    const k = Math.min(1, 2048 / Math.max(bmp.width, bmp.height));
    const w = Math.max(1, Math.round(bmp.width * k));
    const h = Math.max(1, Math.round(bmp.height * k));
    const c = document.createElement('canvas');
    c.width = w; c.height = h;
    const g = c.getContext('2d');
    g.fillStyle = '#000'; g.fillRect(0, 0, w, h);
    g.drawImage(bmp, 0, 0, w, h);
    if (bmp.close) bmp.close();
    const blob = await new Promise((r) => c.toBlob(r, 'image/jpeg', 0.85));
    c.width = 0; c.height = 0;
    return blob ? { blob, w, h } : null;
  }

  function svgIcon(d) {
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('width', '22'); svg.setAttribute('height', '22'); svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(NS, 'path');
    path.setAttribute('fill', 'currentColor'); path.setAttribute('d', d);
    svg.append(path);
    return svg;
  }
  function fmtDur(s) { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); }
  function mediaNode(kind, name, size, w, h, opt = {}) {
    if (kind === 'audio') {
      const box = el('div', 'att att-audio');
      const play = el('button', 'att-play', '');
      play.type = 'button';
      play.disabled = true;
      play.setAttribute('aria-label', 'Play voice message');
      play.append(svgIcon('M8 5v14l11-7z'));
      const bar = el('span', 'att-bar');
      bar.append(el('span', 'att-bar-fill'));
      box.append(play, bar, el('span', 'att-time', fmtDur(opt.dur || 0)));
      return box;
    }
    if (kind === 'image' && opt.once) {
      const box = el('div', 'att att-once');
      const icon = el('span', 'att-icon');
      icon.append(svgIcon('M12 4.5C7 4.5 2.7 7.6 1 12c1.7 4.4 6 7.5 11 7.5s9.3-3.1 11-7.5c-1.7-4.4-6-7.5-11-7.5zm0 12.5a5 5 0 1 1 0-10 5 5 0 0 1 0 10zm0-8a3 3 0 1 0 0 6 3 3 0 0 0 0-6z'));
      const txt = el('span', 'att-text');
      txt.append(el('span', 'att-name', 'Photo · view once'), el('span', 'att-sub', opt.mine ? 'Sent. You cannot open it either.' : 'Receiving …'));
      box.append(icon, txt);
      return box;
    }
    const box = el('div', kind === 'image' ? 'att att-image' : 'att att-file');
    if (kind === 'image') {
      if (w > 0 && h > 0) box.style.aspectRatio = w + ' / ' + h;
      box.append(el('div', 'att-progress', ''));
    } else {
      const icon = el('span', 'att-icon');
      icon.append(svgIcon('M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6zm-1 7V3.5L18.5 9H13z'));
      const txt = el('span', 'att-text');
      txt.append(el('span', 'att-name', name), el('span', 'att-sub', fmtSize(size)));
      const save = el('button', 'btn att-save', 'Save');
      save.type = 'button';
      save.disabled = true;
      box.append(icon, txt, save);
    }
    return box;
  }
  function setProgress(wrap, frac, label) {
    const box = wrap && wrap.querySelector('.att');
    if (!box) return;
    box.style.setProperty('--p', String(Math.max(0, Math.min(1, frac))));
    const pr = box.querySelector('.att-progress');
    if (pr) pr.textContent = label || Math.round(frac * 100) + ' %';
    const sub = box.querySelector('.att-sub');
    if (sub && label) sub.textContent = label;
  }
  function audioType(b) {
    if (b.length > 12 && dec.decode(b.subarray(4, 8)) === 'ftyp') return 'audio/mp4';
    if (b.length > 4 && b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return 'audio/webm';
    if (b.length > 4 && dec.decode(b.subarray(0, 4)) === 'OggS') return 'audio/ogg';
    return null;
  }
  function showMedia(wrap, bytes, kind, name, size) {
    const box = wrap && wrap.querySelector('.att');
    if (!box || !wrap.isConnected) return;
    if (!replaying && wrap.dataset.hist === '1' && wrap.dataset.mid && !wrap.dataset.once) toParent({ type: 'hist-media', mid: wrap.dataset.mid, owner: wrap.dataset.owner, bytes: bytes.slice() });
    if (kind === 'audio') { showAudio(wrap, box, bytes); return; }
    const type = kind === 'image' ? imageType(bytes) : null;
    if (kind === 'image' && !type) { failMedia(wrap, 'Not a valid image. Discarded.'); return; }
    if (kind === 'image' && wrap.dataset.once) { showOnce(wrap, box, bytes, type); return; }
    const url = URL.createObjectURL(new Blob([bytes], { type: type || 'application/octet-stream' }));
    mediaUrls.set(wrap, url);
    box.classList.add('done');
    if (type) {
      const img = document.createElement('img');
      img.alt = 'Photo';
      img.decoding = 'async';
      img.src = url;
      img.addEventListener('click', () => openViewer(url));
      box.replaceChildren(img);
    } else {
      box.querySelector('.att-sub').textContent = fmtSize(size);
      const save = box.querySelector('.att-save');
      save.disabled = false;
      save.addEventListener('click', () => {
        const a = document.createElement('a');
        a.href = url;
        a.download = name;
        a.rel = 'noopener';
        document.body.append(a);
        a.click();
        a.remove();
      });
    }
  }
  // Sprachnachricht: eigener, schlichter Spieler (Abspielen/Pause, Fortschritt, Dauer)
  const audios = new WeakMap();
  function showAudio(wrap, box, bytes) {
    const type = audioType(bytes);
    if (!type) { failMedia(wrap, 'Not a valid voice message. Discarded.'); return; }
    const url = URL.createObjectURL(new Blob([bytes], { type }));
    mediaUrls.set(wrap, url);
    box.classList.add('done');
    const play = box.querySelector('.att-play');
    const fill = box.querySelector('.att-bar-fill');
    const time = box.querySelector('.att-time');
    const total = Number(wrap.dataset.dur) || 0;
    play.disabled = false;
    const audio = new Audio();
    audio.preload = 'metadata';
    audio.src = url;
    audios.set(wrap, audio);
    const icon = (d) => { play.replaceChildren(svgIcon(d)); };
    audio.addEventListener('timeupdate', () => {
      const dur = Number.isFinite(audio.duration) && audio.duration > 0 ? audio.duration : total || 1;
      fill.style.width = Math.min(100, (audio.currentTime / dur) * 100) + '%';
      time.textContent = fmtDur(audio.currentTime);
    });
    audio.addEventListener('ended', () => { icon('M8 5v14l11-7z'); fill.style.width = '0%'; time.textContent = fmtDur(total || audio.duration || 0); play.setAttribute('aria-label', 'Play voice message'); });
    play.addEventListener('click', () => {
      if (audio.paused) {
        for (const m of document.querySelectorAll('.msg')) { const o = audios.get(m); if (o && o !== audio) o.pause(); }
        audio.play().catch(() => toast('Could not play this voice message.'));
        icon('M6 5h4v14H6zm8 0h4v14h-4z');
        play.setAttribute('aria-label', 'Pause');
      } else {
        audio.pause();
        icon('M8 5v14l11-7z');
        play.setAttribute('aria-label', 'Play voice message');
      }
    });
  }
  // Foto zur Einmal-Ansicht: nur auf Antippen im Vollbild, danach sofort gelöscht.
  // Schützt nicht vor Bildschirmfotos oder einer zweiten Kamera.
  function showOnce(wrap, box, bytes, type) {
    if (wrap.dataset.owner === 'me') { bytes.fill(0); return; }
    const url = URL.createObjectURL(new Blob([bytes], { type }));
    mediaUrls.set(wrap, url);
    box.classList.add('done', 'ready');
    box.querySelector('.att-sub').textContent = 'Tap to open. Gone after closing.';
    box.tabIndex = 0;
    box.setAttribute('role', 'button');
    const open = () => {
      if (!mediaUrls.get(wrap)) return;
      openViewer(url, () => {
        dropMedia(wrap);
        box.classList.remove('ready');
        box.removeAttribute('role');
        box.tabIndex = -1;
        box.querySelector('.att-sub').textContent = 'Opened';
      });
    };
    box.addEventListener('click', open);
    box.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } });
  }
  // ---------- Sprachnachricht aufnehmen ----------
  // Antippen startet, «Senden» schickt, Papierkorb verwirft. Höchstens 5 Minuten.
  // Die Aufnahme geht wie jede Datei verschlüsselt über die Ratchet.
  let rec = null;
  const REC_MAX_S = 300;
  function pickMime() {
    for (const t of ['audio/mp4', 'audio/webm;codecs=opus', 'audio/webm', 'audio/ogg;codecs=opus']) {
      if (window.MediaRecorder && MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(t)) return t;
    }
    return '';
  }
  async function startRec() {
    if (rec) return;
    if (!window.MediaRecorder || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) { toast('Voice messages are not supported here.'); return; }
    if (call) { toast('Not possible during a call.'); return; }
    if (!recipients()) return;
    const gen = startRec.gen = (startRec.gen || 0) + 1;
    let stream;
    try { stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } }); }
    catch { toast('Microphone access is blocked. Allow it in the settings.'); return; }
    if (rec || gen !== startRec.gen) { stream.getTracks().forEach((t) => t.stop()); return; } // inzwischen Chat verlassen
    const mime = pickMime();
    let mr;
    try { mr = new MediaRecorder(stream, mime ? { mimeType: mime, audioBitsPerSecond: 32000 } : { audioBitsPerSecond: 32000 }); }
    catch { stream.getTracks().forEach((t) => t.stop()); toast('Could not start recording.'); return; }
    rec = { mr, stream, chunks: [], start: Date.now(), send: false, timer: null };
    const r = rec;
    mr.ondataavailable = (e) => { if (e.data && e.data.size) r.chunks.push(e.data); };
    mr.onstop = () => finishRec(r);
    mr.start(1000);
    $('composer').classList.add('recording');
    $('rec-bar').hidden = false;
    r.timer = setInterval(() => {
      const s = (Date.now() - r.start) / 1000;
      $('rec-time').textContent = fmtDur(s);
      if (s >= REC_MAX_S) holdRec();
    }, 250);
  }
  // Zeitlimit: Mikrofon aus, die Aufnahme bleibt liegen. Gesendet wird nur mit der Sendetaste.
  function holdRec() {
    if (!rec || rec.held) return;
    const r = rec;
    r.held = true;
    r.end = Date.now();
    clearInterval(r.timer);
    try { r.mr.stop(); } catch {}
    r.stream.getTracks().forEach((t) => t.stop());
    toast('Recording stopped at ' + fmtDur(REC_MAX_S) + '. Tap send to send it, or delete it.');
  }
  function stopRec(send) {
    if (!rec) return;
    const r = rec;
    r.send = send;
    r.released = true;
    if (!r.end) r.end = Date.now();
    clearInterval(r.timer);
    if (r.held) { finishRec(r); return; }
    try { r.mr.stop(); } catch { finishRec(r); }
  }
  function finishRec(r) {
    if (r.done || (r.held && !r.released)) return;
    r.done = true;
    if (rec === r) rec = null;
    r.stream.getTracks().forEach((t) => t.stop());
    $('composer').classList.remove('recording');
    $('rec-bar').hidden = true;
    $('rec-time').textContent = '0:00';
    const dur = ((r.end || Date.now()) - r.start) / 1000;
    if (!r.send) { r.chunks.length = 0; return; }
    if (dur < 1) { r.chunks.length = 0; toast('Too short. Tap the microphone, speak, then send.'); return; }
    const type = (r.mr.mimeType || 'audio/webm').split(';')[0];
    const blob = new Blob(r.chunks, { type });
    r.chunks.length = 0;
    const ext = type === 'audio/mp4' ? 'm4a' : type === 'audio/ogg' ? 'ogg' : 'webm';
    sendFile(new File([blob], 'Voice message.' + ext, { type }), { audio: true, dur }).catch(() => toast('Could not send the voice message.'));
  }

  function failMedia(wrap, text) {
    const box = wrap && wrap.querySelector('.att');
    if (!box) return;
    box.classList.add('failed');
    box.replaceChildren(el('span', 'att-fail', text));
  }
  function dropMedia(wrap) {
    const au = audios.get(wrap);
    if (au) { au.pause(); au.removeAttribute('src'); audios.delete(wrap); }
    const url = mediaUrls.get(wrap);
    if (url) { URL.revokeObjectURL(url); mediaUrls.delete(wrap); }
    for (const [k, t] of incoming) if (t.wrap === wrap) { incoming.delete(k); t.parts = null; }
    if (viewer && viewer.dataset.url === url) closeViewer();
  }
  let viewer = null;
  function openViewer(url, onClose) {
    closeViewer();
    viewer = el('div', 'viewer');
    viewer._onClose = onClose || null;
    viewer.dataset.url = url;
    viewer.setAttribute('role', 'dialog');
    viewer.setAttribute('aria-label', 'Photo');
    const img = document.createElement('img');
    img.alt = 'Photo';
    img.src = url;
    const close = el('button', 'btn icon-btn viewer-close', '');
    close.type = 'button';
    close.setAttribute('aria-label', 'Close');
    close.append(svgIcon('M18.3 5.7 16.9 4.3 12 9.2 7.1 4.3 5.7 5.7 10.6 12l-4.9 4.9 1.4 1.4 4.9-4.9 4.9 4.9 1.4-1.4-4.9-4.9z'));
    viewer.append(img, close);
    viewer.addEventListener('click', closeViewer);
    document.body.append(viewer);
  }
  function closeViewer() {
    if (!viewer) return;
    const done = viewer._onClose;
    viewer.remove();
    viewer = null;
    if (done) done();
  }

  async function sendFile(file, opt = {}) {
    if (!file) return;
    let ready = recipients();
    if (!ready) return;
    let kind = opt.audio ? 'audio' : 'file';
    let blob = file;
    let name = cleanFileName(file.name);
    let w = 0;
    let h = 0;
    const looksImage = /^image\//.test(file.type) || (!file.type && /\.(jpe?g|png|heic|heif|webp|gif|tiff?|avif|dng)$/i.test(file.name || ''));
    if (!opt.audio && looksImage) {
      const p = await prepareImage(file).catch(() => null);
      if (p) { kind = 'image'; blob = p.blob; w = p.w; h = p.h; name = name.replace(/\.[^.]*$/, '') + '.jpg'; }
      else {
        // Ohne Umwandlung bleiben versteckte Angaben im Original (z. B. der Aufnahmeort). Nur auf ausdrücklichen Wunsch.
        if (opt.once) { toast('This photo could not be prepared.'); return; }
        const ok = typeof confirm === 'function' && confirm('This photo could not be converted, so hidden details such as the location where it was taken could not be removed. Send the original file anyway?');
        if (!ok) return;
      }
    }
    if (opt.once && kind !== 'image') { toast('View once works for photos only.'); return; }
    const once = !!opt.once;
    const dur = kind === 'audio' ? Math.max(0, Math.min(600, Math.round(opt.dur || 0))) : 0;
    if (blob.size > FILE_MAX) { toast('Too large: up to ' + fmtSize(FILE_MAX) + ' per file.'); return; }
    if (!blob.size) { toast('This file is empty.'); return; }
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const sha = hex(await sha256(bytes));
    const id = hex(rand(16));
    const n = Math.ceil(bytes.length / CHUNK);
    const ttl = clampTtl(Number($('ttl').value));
    // Empfänger erst nach der Vorbereitung gemeinsam bestimmen: wer inzwischen online kam, wechselt vom Postfach zur Live-Verbindung.
    ready = recipients(true);
    if (!ready) { bytes.fill(0); toast('Nothing was sent. Try again when connected.'); return; }
    // Erst prüfen, dann anzeigen: sonst landet eine abgelehnte Datei schon im Verlauf.
    let offT = offTargets();
    // Postfach: Platz für die ganze Datei (verschlüsselt fast doppelt so gross). Grössere Dateien nur an Anwesende.
    if (offT.length && bytes.length > OFF_FILE_MAX) {
      offT = [];
      toast('Files over ' + fmtSize(OFF_FILE_MAX) + ' only reach people who are in the chat right now.');
      if (!ready.length) { bytes.fill(0); return; }
    }
    // Selbstzerstörung kürzer als die Übertragung: gar nicht erst anfangen.
    if (ttl && n * (ready.length + offT.length) * 110 > ttl * 1000 * 0.8) {
      bytes.fill(0);
      toast('This file takes longer to send than its disappearing time. Choose a longer time or turn it off.');
      return;
    }
    const wrap = addMessage({ mine: true, nick: state.nick, ttl, ts: Date.now(), node: mediaNode(kind, name, bytes.length, w, h, { once, dur, mine: true }), mid: id, owner: 'me', kind, media: { name, size: bytes.length, w, h, dur, once } });
    if (once) wrap.dataset.once = '1';
    if (dur) wrap.dataset.dur = String(dur);
    if (!once) showMedia(wrap, bytes.slice(), kind, name, bytes.length);
    wrap.classList.add('sending');
    const meta = { k: 'file', id, kind, name, size: bytes.length, n, sha, w, h, ttl };
    if (once) meta.once = true;
    if (dur) meta.dur = dur;
    // Übergaben je Empfänger zählen: wer den Kopf oder ein Stück nicht bekommt, gilt als nicht erreicht.
    const [live0, off0] = await Promise.all([Promise.all(ready.map((p) => sendTo(p, meta))), sendOff(meta, offT)]);
    const bad = new Set();
    ready.forEach((p, i) => { if (live0[i] !== true) bad.add(p); });
    offT.forEach((t, i) => { if (!off0 || off0[i] !== true) bad.add(t); });
    const total = n * (ready.length + offT.length) || 1;
    let sent = 0;
    for (let i = 0; i < n; i++) {
      if (!wrap.isConnected || wrap.classList.contains('is-deleted')) break; // abgelaufen, gelöscht oder Chat beendet
      const d = b64u.enc(bytes.subarray(i * CHUNK, (i + 1) * CHUNK));
      for (const p of ready) {
        const gone = () => isUBlocked(p.idKey) || state.blocked.has(p.idKey) || state.peers.get(p.id) !== p || !wrap.isConnected || wrap.classList.contains('is-deleted');
        if (bad.has(p)) continue;
        if (gone()) { bad.add(p); continue; } // weg oder blockiert: hat die Datei nicht vollständig
        await pace();
        if (gone()) { bad.add(p); continue; } // auch während der Pause geprüft
        if ((await sendTo(p, { k: 'fchunk', id, i, d })) !== true) { bad.add(p); continue; }
        sent += 1;
      }
      for (const t of offT) {
        const gone = () => isUBlocked(t[0]) || state.blocked.has(t[0]) || !wrap.isConnected || wrap.classList.contains('is-deleted');
        if (bad.has(t)) continue;
        if (gone()) { bad.add(t); continue; }
        await pace();
        if (gone()) { bad.add(t); continue; }
        const r = await sendOff(ttl ? { k: 'fchunk', id, i, d, ttl } : { k: 'fchunk', id, i, d }, [t]); // ttl: auch die Stücke nur 1 Tag im Postfach
        if (!r || r[0] !== true) { bad.add(t); continue; }
        sent += 1;
      }
      setSending(wrap, sent / total);
    }
    wrap.classList.remove('sending');
    bytes.fill(0);
    const count = ready.length + offT.length;
    if (count && bad.size >= count) {
      // Niemand hat die Datei bekommen: nicht als gesendet zeigen.
      const t = wrap.querySelector && wrap.querySelector('.foot .when');
      if (t) t.textContent = 'Not sent';
      // Nicht als gesendete Datei im Verlauf behalten.
      if (wrap.dataset && wrap.dataset.hist === '1') toParent({ type: 'hist-del', mid: id, owner: 'me', gone: true });
      if (wrap.isConnected && !wrap.classList.contains('is-deleted')) toast('The file was not sent. Send it again when connected.');
      return;
    }
    setSending(wrap, 1);
    if (bad.size) toast('The file did not reach everyone. Send it again when everyone is connected.');
  }
  function setSending(wrap, frac) {
    const t = wrap.querySelector('.foot .when');
    if (!t) return;
    if (!t.dataset.time) t.dataset.time = t.textContent;
    t.textContent = frac >= 1 ? t.dataset.time : 'Sending ' + Math.round(frac * 100) + ' %';
  }

  function onFileStart(peer, m) {
    const id = typeof m.id === 'string' && /^[0-9a-f]{32}$/.test(m.id) ? m.id : null;
    const kind = m.kind === 'image' || m.kind === 'audio' ? m.kind : 'file';
    const once = kind === 'image' && m.once === true;
    const dur = kind === 'audio' && Number(m.dur) > 0 ? Math.min(600, Math.round(Number(m.dur))) : 0;
    const size = Number(m.size);
    const n = Number(m.n);
    if (!id || !Number.isInteger(size) || size < 1 || size > FILE_MAX || n !== Math.ceil(size / CHUNK) || typeof m.sha !== 'string' || !/^[0-9a-f]{64}$/.test(m.sha)) return;
    const key = peer.idKey + '|' + id; // Identität statt Sitzung: Postfach und Live-Verbindung ergänzen sich
    if (incoming.has(key)) return;
    if (findMsg(id, state.own.has(peer.idKey) ? 'me' : peer.idKey)) return; // schon da (gleicher Absender, gleiche ID)
    if (onMsgAction.tomb && onMsgAction.tomb.has((state.own.has(peer.idKey) ? 'me' : peer.idKey) + '|' + id)) return; // schon gelöscht
    let mine = 0;
    let bytes = 0;
    for (const t of incoming.values()) { bytes += t.size; if (t.peer.idKey === peer.idKey) mine += 1; }
    const own = state.own.has(peer.idKey);
    const name = cleanFileName(m.name);
    const w = Number(m.w) > 0 && Number(m.w) <= 8192 ? Number(m.w) : 0;
    const h = Number(m.h) > 0 && Number(m.h) <= 8192 ? Number(m.h) : 0;
    const base = own ? { mine: true, nick: state.nick, via: ownName(peer.idKey) } : { mine: false, nick: peer.nick, tag: peer.tag, ok: groupVerified(peer.idKey) };
    const wrap = addMessage({ ...base, ttl: clampTtl(m.ttl), ts: m.ts, node: mediaNode(kind, name, size, w, h, { once, dur, mine: own }), mid: id, owner: own ? 'me' : peer.idKey, kind, media: { name, size, w, h, dur, once } });
    if (once) wrap.dataset.once = '1';
    if (dur) wrap.dataset.dur = String(dur);
    if (!own) toParent({ type: 'unread' });
    if (mine >= IN_MAX_PER_PEER || bytes + size > IN_MAX_BYTES) { failMedia(wrap, 'Too many files at once. Not received.'); return; }
    const t = { peer, id, kind, name, size, n, sha: m.sha, parts: new Array(n), got: 0, wrap, start: Date.now() };
    incoming.set(key, t);
    setProgress(wrap, 0, kind === 'image' ? 'Receiving …' : 'Receiving … 0 %');
    setTimeout(() => {
      if (incoming.get(key) === t) { incoming.delete(key); t.parts = null; failMedia(wrap, 'Transfer interrupted.'); }
    }, IN_TIMEOUT_MS);
  }
  async function onFileChunk(peer, m) {
    if (typeof m.id !== 'string') return;
    const key = peer.idKey + '|' + m.id;
    const t = incoming.get(key);
    if (!t || !t.parts) return;
    const i = Number(m.i);
    if (!Number.isInteger(i) || i < 0 || i >= t.n || t.parts[i] || typeof m.d !== 'string') return;
    let d;
    try { d = b64u.dec(m.d); } catch { return; }
    const want = i < t.n - 1 ? CHUNK : t.size - (t.n - 1) * CHUNK;
    if (d.length !== want) { incoming.delete(key); t.parts = null; failMedia(t.wrap, 'Transfer damaged. Discarded.'); return; }
    t.parts[i] = d;
    t.got += 1;
    const frac = t.got / t.n;
    if (t.kind !== 'audio') setProgress(t.wrap, frac, (t.kind === 'image' && !t.wrap.dataset.once ? '' : 'Receiving … ') + Math.round(frac * 100) + ' %');
    if (t.got < t.n) return;
    incoming.delete(key);
    const all = new Uint8Array(t.size);
    let off = 0;
    for (const p of t.parts) { all.set(p, off); off += p.length; p.fill(0); }
    t.parts = null;
    if (hex(await sha256(all)) !== t.sha) { all.fill(0); failMedia(t.wrap, 'Checksum wrong. Discarded.'); return; }
    showMedia(t.wrap, all, t.kind, t.name, t.size);
  }

  // ---------- Mehrere Geräte (wie bei Signal: jedes Gerät mit eigenem Schlüssel) ----------
  // Jedes Gerät hat in jedem Chat eine eigene Identität.
  // Gruppe: zwei Identitäten gelten für die anderen nur dann als dieselbe Person, wenn BEIDE das über
  //   ihren eigenen Ende-zu-Ende-Kanal bestätigen (gegenseitige Geräte-Listen).
  // Stammbaum: das Gerät, das ein anderes verknüpft hat, ist dessen Elternteil. Gilt erst, wenn Kind
  //   («up») und Elternteil («kids») es beide erklären; das erste bestätigte Paar bleibt für immer.
  //   Entfernen dürfen nur Vorfahren: ein gestohlenes, entferntes Gerät kann seine Besitzer nie sperren.
  // Eigene Geräte: ich, Geräte mit meinem Einmal-Token aus der Verknüpfung, und deren Nachfahren.
  const MAX_DEV = 8;
  const IDKEY_RE = /^[A-Za-z0-9_-]{43}~[A-Za-z0-9_-]{43}$/;
  const isIdKey = (k) => typeof k === 'string' && IDKEY_RE.test(k);
  const myKey = () => state.id.xB64 + '~' + b64u.enc(state.id.qh);
  function devInfo(d, prev) {
    const raw = d && (typeof d.id === 'string' ? d.id : d.dev);
    const id = typeof raw === 'string' && /^[0-9a-f]{16,32}$/.test(raw) ? raw : (prev && prev.dev) || '';
    const name = d && typeof d.name === 'string' ? cleanName(d.name) : '';
    return { dev: id, name: name || (prev && prev.name) || 'other device' };
  }
  const ownName = (k) => (state.own.get(k) || {}).name || 'other device';
  function cleanPend(a) {
    const now = Date.now();
    return a.filter((p) => p && typeof p.h === 'string' && /^[0-9a-f]{64}$/.test(p.h) && Number(p.exp) > now).slice(-32)
      .map((p) => ({ h: p.h, exp: Number(p.exp), dev: typeof p.dev === 'string' ? p.dev.slice(0, 32) : '' }));
  }
  function loadDevices(spec) {
    state.dev = devInfo(spec.dev || {}, null);
    state.own = new Map();
    for (const o of Array.isArray(spec.own) ? spec.own.slice(0, MAX_DEV) : []) if (o && isIdKey(o.k)) state.own.set(o.k, devInfo(o, null));
    state.own.set(myKey(), { dev: state.dev.dev, name: state.dev.name || 'this device' });
    if (spec.claims && typeof spec.claims === 'object') {
      for (const [k, l] of Object.entries(spec.claims).slice(0, 64)) if (isIdKey(k) && Array.isArray(l)) state.claims.set(k, l.filter(isIdKey).slice(0, MAX_DEV));
    }
    if (spec.par && typeof spec.par === 'object') {
      for (const [c, p] of Object.entries(spec.par).slice(0, 128)) if (isIdKey(c) && isIdKey(p) && c !== p) state.par.set(c, p);
    }
    state.up = isIdKey(spec.up) ? spec.up : null;
    if (state.up && !state.par.has(myKey())) state.par.set(myKey(), state.up);
    for (const k of Array.isArray(spec.revoked) ? spec.revoked : []) if (isIdKey(k)) { state.revoked.add(k); state.gone.add(k); }
    for (const k of Array.isArray(spec.gone) ? spec.gone : []) if (isIdKey(k)) state.gone.add(k);
    for (const k of state.gone) state.own.delete(k);
    state.pend = cleanPend(Array.isArray(spec.pend) ? spec.pend : []);
    state.claim = typeof spec.claim === 'string' && /^[0-9a-f]{64}$/.test(spec.claim) ? spec.claim : null;
  }
  function devState() {
    const own = [...state.own].filter(([k]) => k !== myKey()).map(([k, o]) => ({ k, dev: o.dev, name: o.name }));
    const claims = {};
    for (const [k, l] of state.claims) if (l.length > 1) claims[k] = l;
    return { own, claims, par: Object.fromEntries([...state.par].slice(-128)), up: state.up, revoked: [...state.revoked].slice(-64), gone: [...state.gone].slice(-64), pend: state.pend, claim: state.claim };
  }
  function linked(a, b) {
    const ca = state.claims.get(a), cb = state.claims.get(b);
    return !!(ca && cb && ca.includes(b) && cb.includes(a));
  }
  function groupOf(k) {
    const g = new Set([k]);
    const q = [k];
    while (q.length && g.size < MAX_DEV) {
      const x = q.shift();
      for (const y of state.claims.get(x) || []) if (!g.has(y) && !state.blocked.has(y) && linked(x, y)) { g.add(y); q.push(y); }
    }
    return g;
  }
  // Geprüft über ein verknüpftes Gerät: nur, wenn weder dieses Gerät noch das geprüfte pausiert oder blockiert ist.
  function groupVerified(k) {
    if (state.blocked.has(k) || state.held.has(k)) return false;
    for (const x of groupOf(k)) if (state.verified.has(x) && !state.held.has(x) && !state.blocked.has(x)) return true;
    return false;
  }
  function groupNick(k) {
    const g = groupOf(k);
    for (const [x, v] of state.known) if (g.has(x)) return v.nick;
    return null;
  }
  function isAncestor(a, k) {
    let x = state.par.get(k);
    for (let i = 0; x && i < 32; i++) { if (x === a) return true; x = state.par.get(x); }
    return false;
  }
  function descendants(k) {
    const out = new Set();
    for (let grew = true, i = 0; grew && i < 32; i++) {
      grew = false;
      for (const [c, p] of state.par) if ((p === k || out.has(p)) && c !== k && !out.has(c)) { out.add(c); grew = true; }
    }
    return out;
  }
  function tryParent(c) {
    if (state.par.has(c)) return;
    const p = state.ups.get(c);
    if (!p || p === c || !(state.kidsDecl.get(p) || []).includes(c) || isAncestor(c, p)) return;
    state.par.set(c, p);
  }
  const myDevs = () => [...state.own.keys()].filter((k) => !state.gone.has(k)).slice(0, MAX_DEV);
  const myKids = () => [...state.par].filter(([c, p]) => p === myKey() && !state.gone.has(c)).map(([c]) => c).slice(0, MAX_DEV);
  function sendDevs(peer) {
    if (state.own.size < 2 && !state.revoked.size && !state.up) return;
    sendTo(peer, { k: 'devs', list: myDevs(), up: state.up, kids: myKids(), rev: [...state.revoked].slice(-32) });
  }
  function broadcastDevs() {
    for (const p of state.peers.values()) if (p.ready && !state.blocked.has(p.idKey)) sendDevs(p);
  }
  // Bestätigte Nachfahren eigener Geräte sind ebenfalls eigene Geräte.
  function refreshOwn() {
    for (const k of [...state.own.keys()]) {
      for (const d of descendants(k)) {
        if (state.own.has(d) || state.gone.has(d) || state.blocked.has(d) || state.own.size >= MAX_DEV) continue;
        const p = [...state.peers.values()].find((x) => x.idKey === d);
        const info = devInfo(p && p.devHint, null);
        state.own.set(d, info);
        state.verified.delete(d);
        state.known.delete(d);
        if (p && p.ready) { p.nick = state.nick; system(['Your device ', { b: info.name }, ' is now linked in this chat.']); }
        if (info.dev) toParent({ type: 'owndev', dev: info });
      }
    }
  }
  function afterReady(peer) {
    sendMbox(peer);
    ringLate(peer, 0);
    // Neues eigenes Gerät: beim alten mit dem Einmal-Token ausweisen.
    if (state.claim && state.own.has(peer.idKey) && peer.idKey !== myKey()) sendTo(peer, { k: 'dev-claim', t: state.claim, dev: state.dev });
    sendDevs(peer);
    sendAdm(peer);
  }
  // Per Push geweckter Teilnehmer ist jetzt da, der Anruf klingelt noch: direkt klingeln lassen.
  function ringLate(peer, n) {
    if (!call || !call.pushed || call.host !== state.myId || call.members.has(peer.id) || call.rung.has(peer.id) || state.peers.get(peer.id) !== peer) return;
    if (!callable().includes(peer)) { if (n < 20) setTimeout(() => ringLate(peer, n + 1), 250); return; }
    call.rung.add(peer.id);
    sendTo(peer, { k: 'call', op: 'ring', cid: call.cid, video: !!call.video, w: call.wake || undefined });
  }
  async function onClaim(peer, m) {
    if (state.blocked.has(peer.idKey) || state.gone.has(peer.idKey)) return;
    if (typeof m.t !== 'string' || !/^[0-9a-f]{64}$/.test(m.t)) return;
    const h = hex(await sha256(enc.encode('sx-link|' + m.t)));
    const i = state.pend.findIndex((p) => p.h === h && p.exp > Date.now());
    if (i < 0) return;
    const p = state.pend[i];
    state.pend.splice(i, 1);
    if (state.own.size >= MAX_DEV) return;
    const info = devInfo(m.dev, null);
    if (p.dev) info.dev = p.dev;
    state.own.set(peer.idKey, info);
    if (!state.par.has(peer.idKey) && !isAncestor(peer.idKey, myKey())) state.par.set(peer.idKey, myKey());
    state.verified.delete(peer.idKey);
    state.known.delete(peer.idKey);
    peer.nick = state.nick;
    renderPeers();
    system(['Your device ', { b: info.name }, ' is now linked in this chat.']);
    broadcastDevs();
  }
  // Gerät samt Nachfahren entfernen (lokal). by: wer es veranlasst hat (für die Meldung).
  function revokeKey(r, byPeer) {
    for (const x of [r, ...descendants(r)]) {
      if (x === myKey() || state.gone.has(x)) continue;
      const wasOwn = state.own.has(x);
      const name = wasOwn ? ownName(x) : null;
      state.own.delete(x);
      if (isAncestor(myKey(), x)) state.revoked.add(x);
      state.gone.add(x);
      state.blocked.add(x); state.verified.delete(x); state.held.delete(x);
      state.claims.delete(x);
      system(wasOwn ? ['Your device ', { b: name }, ' was removed. Nothing more is sent to it.']
        : [{ b: byPeer ? byPeer.nick : 'Someone' }, ' removed one of their devices. Nothing more is sent to it.'], true);
    }
  }
  function onDevs(peer, m) {
    if (state.blocked.has(peer.idKey) || state.gone.has(peer.idKey)) return;
    if (!Array.isArray(m.list)) return;
    const list = [...new Set(m.list.filter(isIdKey))].slice(0, MAX_DEV);
    if (!list.includes(peer.idKey)) return;
    const before = groupOf(peer.idKey);
    state.claims.set(peer.idKey, list);
    if (isIdKey(m.up) && m.up !== peer.idKey) state.ups.set(peer.idKey, m.up);
    const kids = Array.isArray(m.kids) ? [...new Set(m.kids.filter(isIdKey))].slice(0, MAX_DEV) : [];
    state.kidsDecl.set(peer.idKey, kids);
    tryParent(peer.idKey);
    for (const c of kids) tryParent(c);
    if (state.claim && state.own.has(peer.idKey) && list.includes(myKey())) state.claim = null;
    // Widerrufe gelten nur von einem Vorfahren des entfernten Geräts.
    for (const r of Array.isArray(m.rev) ? m.rev.filter(isIdKey).slice(-32) : []) {
      if (r === peer.idKey || state.gone.has(r) || !isAncestor(peer.idKey, r)) continue;
      if (r === myKey()) {
        if (!state.removedSeen) { state.removedSeen = true; system(['This device was removed by your device ', { b: ownName(peer.idKey) }, '. The others no longer send to it.'], true); }
        continue;
      }
      revokeKey(r, peer);
    }
    refreshOwn();
    if (!state.own.has(peer.idKey)) {
      const after = groupOf(peer.idKey);
      if (after.size > before.size) {
        const nick = groupNick(peer.idKey) || peer.nick;
        for (const p of state.peers.values()) {
          if (!p.ready || !after.has(p.idKey) || p.nick === nick) continue;
          p.nick = nick;
          state.known.set(p.idKey, { nick });
        }
        system([{ b: nick }, ' uses ' + after.size + ' linked devices. Each device confirmed the others end-to-end.', groupVerified(peer.idKey) ? ' Verified.' : '']);
      }
    }
    renderPeers();
  }
  // Entfernen auf Wunsch der Chat-Liste (Einstellungen › Geräte).
  function revokeOwn(keys) {
    let notAncestor = false;
    for (const k of keys) {
      if (k === myKey() || state.gone.has(k)) continue;
      if (!isAncestor(myKey(), k)) notAncestor = true;
      revokeKey(k, null);
      state.revoked.add(k); // auch ohne Vorfahren-Recht verbreiten; die anderen prüfen selbst
    }
    renderPeers();
    if (notAncestor) system(['Contacts only accept the removal from the device that linked it (or one before). Remove it there as well.'], true);
    // Auch das entfernte Gerät erfährt es (danach bekommt es nichts mehr).
    for (const p of state.peers.values()) if (p.ready && (!state.blocked.has(p.idKey) || keys.includes(p.idKey))) sendDevs(p);
  }

  // Einmal-Ticket für ein neues eigenes Gerät (die Chat-Liste fordert es bei der Verknüpfung an).
  async function makeTicket(nonce) {
    for (let i = 0; i < 40 && !(state.ws && state.ws.readyState === WebSocket.OPEN && state.myId); i++) await new Promise((r) => setTimeout(r, 500));
    if (!(state.ws && state.ws.readyState === WebSocket.OPEN && state.myId)) { toParent({ type: 'ticket', nonce, ticket: null }); return; }
    const ticket = rand(32);
    state.ws.send(JSON.stringify({ type: 'invite', h: hex(await sha256(enc.encode('sx-ticket|' + hex(ticket)))) }));
    const d = devState();
    toParent({ type: 'ticket', nonce, ticket: hex(ticket), me: myKey(), own: d.own, par: d.par, claims: d.claims });
    wipe(ticket);
  }

  // Dauerhafter Zugang für den Support: nur der Hash des Zugangsschlüssels geht an den Server.
  async function makeGrant(nonce, h) {
    for (let i = 0; i < 40 && !(state.ws && state.ws.readyState === WebSocket.OPEN && state.myId); i++) await new Promise((r) => setTimeout(r, 500));
    if (!(state.ws && state.ws.readyState === WebSocket.OPEN && state.myId)) { toParent({ type: 'ticket', nonce, ok: false }); return; }
    const ok = await new Promise((res) => {
      state.grantWait = res;
      state.ws.send(JSON.stringify({ type: 'grant', h }));
      setTimeout(() => { if (state.grantWait === res) { state.grantWait = null; res(false); } }, 10000);
    });
    toParent({ type: 'ticket', nonce, ok });
  }

  // ---------- Verknüpfungskanal (eigener Einmal-Raum, Ende-zu-Ende) ----------
  // Der Link enthält einen Hash der Identität des alten Geräts: das neue Gerät spricht nachweislich mit
  // ihm (auch ein Server mit gestohlenem Link kann sich nicht dazwischen schalten). Das alte Gerät gibt
  // erst frei, wenn dort der Code des neuen Geräts eingetippt wurde; das neue Gerät bestätigt danach,
  // dass es die angebotenen Chats wirklich von seinem eigenen Gerät übernehmen will.
  const idCommit = async (xPub, qh) => b64u.enc(await sha256(concat(enc.encode('sx-link-id|'), xPub, qh)));
  async function openLink(spec) {
    state.link = spec.link === 'host' ? 'host' : 'guest';
    state.dev = devInfo(spec.dev || {}, null);
    state.nick = cleanName(spec.nick || '') || 'Me';
    state.cred = hex(rand(32));
    if (state.link === 'guest') {
      state.secret = b64u.dec(spec.secret);
      state.ticket = /^[0-9a-f]{64}$/.test(spec.ticket || '') ? spec.ticket : null;
      state.commit = typeof spec.commit === 'string' ? spec.commit : '';
      state.invited = true;
    } else state.secret = rand(32);
    state.room = await deriveRoom(state.secret, '');
    state.id = await makeId();
    connect();
  }
  async function linkCode() {
    const ticket = rand(32);
    state.ws.send(JSON.stringify({ type: 'invite', h: hex(await sha256(enc.encode('sx-ticket|' + hex(ticket)))) }));
    const commit = await idCommit(state.id.xPub, state.id.qh);
    toParent({ type: 'link-code', link: SHARE_ORIGIN + '/app/#link.' + b64u.enc(state.secret) + '.' + b64u.enc(ticket) + '.' + commit });
    wipe(ticket);
  }
  async function onLinkMsg(peer, m) {
    if (!peer.ready) {
      if (state.linkPeer) return; // nur ein Gerät pro Verknüpfung
      if (state.link === 'guest' && (await idCommit(peer.x, peer.qh)) !== state.commit) { toParent({ type: 'link-fail', why: 'commit' }); state.closing = true; return; }
      peer.ready = true;
      state.linkPeer = peer;
      // Der Code hängt am geheimen Kanalmaterial, nicht nur an öffentlichen Schlüsseln: Ein Server, der den
      // Link kennt, kann sich nicht mit einer passend gesuchten Identität als Erster dazwischendrängen.
      if (!peer.sas) { toParent({ type: 'link-fail', why: 'commit' }); state.closing = true; return; }
      const h = await sha256(concat(enc.encode('sx-link-code-v2|'), peer.sas));
      const code = String(new DataView(h.buffer).getUint32(0) % 1000000).padStart(6, '0');
      toParent({ type: 'link-peer', code, dev: devInfo(m.dev, null) });
      return;
    }
    if (peer !== state.linkPeer) return;
    if (state.link === 'guest') {
      if (m.k === 'link-offer') toParent({ type: 'link-offer', n: Number(m.n) || 0, names: Array.isArray(m.names) ? m.names.filter((x) => typeof x === 'string').slice(0, 50).map(cleanName) : [] });
      else if (m.k === 'link-item' && m.item && typeof m.item === 'object') toParent({ type: 'link-item', item: m.item });
      else if (m.k === 'link-done') { state.linkDone = true; toParent({ type: 'link-done', profile: m.profile }); } // Bestätigung erst nach dem Import (link-result)
    } else {
      if (m.k === 'link-go' && state.linkOffered && !state.linkGo) { state.linkGo = true; toParent({ type: 'link-go' }); }
      else if (m.k === 'link-ack' && state.linkEnded) {
        state.linkDone = true;
        const num = (x) => (Number.isInteger(x) && x >= 0 && x < 10000 ? x : null);
        toParent({ type: 'link-sent', added: num(m.added), failed: num(m.failed), pending: m.pending === true });
      }
    }
  }
  function onLinkParent(m) {
    const peer = state.linkPeer;
    if (!peer || !peer.r) return;
    if (state.link === 'host') {
      if (m.type === 'link-offer') { state.linkOffered = true; sendTo(peer, { k: 'link-offer', n: Number(m.n) || 0, names: Array.isArray(m.names) ? m.names.slice(0, 50) : [] }); }
      else if (m.type === 'link-item' && state.linkGo && m.item) sendTo(peer, { k: 'link-item', item: m.item });
      else if (m.type === 'link-end' && state.linkGo) { state.linkEnded = true; sendTo(peer, { k: 'link-done', profile: m.profile }); }
    } else if (m.type === 'link-accept') sendTo(peer, { k: 'link-go' });
    else if (m.type === 'link-result' || m.type === 'link-pending') sendTo(peer, { k: 'link-ack', added: Number(m.added) || 0, failed: Number(m.failed) || 0, pending: m.type === 'link-pending' });
  }

  // ---------- Sicherheitsanzeige (live) ----------
  // Zeigt nur, was tatsächlich läuft: Verfahren, Schlüssel-Kennungen (Hashes öffentlicher Schlüssel,
  // nie geheime Bytes), Zähler der Ratchet und bei Anrufen die von WebRTC gemeldeten Verfahren.
  let secTimer = null;
  let secGen = 0;
  let secBox = null;
  const keyId = async (bytes) => hex((await sha256(bytes)).slice(0, 6)).toUpperCase().replace(/(.{4})(?=.)/g, '$1 ');
  function ago(t) {
    if (!t) return '–';
    const s = Math.max(0, Math.round((Date.now() - t) / 1000));
    return s < 60 ? s + ' s ago' : s < 3600 ? Math.round(s / 60) + ' min ago' : Math.round(s / 3600) + ' h ago';
  }
  function secRow(list, k, v, live) {
    const row = el('div', 'sec-row');
    row.append(el('span', 'sec-k', k), el('span', 'sec-v' + (live ? ' live' : ''), v));
    list.append(row);
  }
  function secBlock(title) {
    const b = el('section', 'sec-block');
    b.append(el('div', 'label', title));
    secBox.append(b);
    return b;
  }
  async function callStats() {
    if (!call || !call.pcs.size) return null;
    const out = [];
    for (const [id, c] of call.pcs) {
      try {
        const stats = await c.pc.getStats();
        let tr = null; let pairId = null; const cands = new Map();
        stats.forEach((r) => {
          if (r.type === 'transport') { tr = r; pairId = r.selectedCandidatePairId; }
          if (r.type === 'local-candidate' || r.type === 'remote-candidate') cands.set(r.id, r);
        });
        let pair = null;
        stats.forEach((r) => { if (r.type === 'candidate-pair' && (r.id === pairId || (!pairId && r.nominated && r.state === 'succeeded'))) pair = r; });
        const local = pair && cands.get(pair.localCandidateId);
        const p = state.peers.get(id);
        out.push({ nick: p ? p.nick : '?', tr, relay: local ? local.candidateType === 'relay' : null, proto: local && local.relayProtocol });
      } catch {}
    }
    return out;
  }
  async function renderSecurity() {
    if ($('sec').hidden) return;
    const my = ++secGen;
    secBox = el('div');
    const ws = state.ws && state.ws.readyState === WebSocket.OPEN;
    const onion = /\.onion$/.test(location.hostname);

    const live = secBlock('Connection');
    secRow(live, 'Status', ws ? 'end-to-end encrypted · live' : 'reconnecting …', ws);
    secRow(live, 'Transport', onion ? 'Tor onion service, end-to-end inside Tor' : 'TLS (HTTPS + secure WebSocket), HSTS');
    secRow(live, 'Tor', onion ? 'active · onion address, no exit node' : 'not in use · Tor Browser offers the .onion address («.onion available»)', onion);
    secRow(live, 'Server sees', 'encrypted messages in 1 KB blocks, never their content · connection data such as time and IP address');
    secRow(live, 'Your identity', 'no account · no phone number · no cookies');

    const crypt = secBlock('Encryption');
    secRow(crypt, 'Key exchange', 'X25519 + ML-KEM-1024 hybrid');
    secRow(crypt, 'Post-quantum', 'ML-KEM-1024 (FIPS 203, NIST level 5)');
    secRow(crypt, 'Messages', 'AES-256-GCM · new key per message');
    secRow(crypt, 'Ratchet', 'Double Ratchet, X25519 + ML-KEM re-key on every reply');
    secRow(crypt, 'Key derivation', 'HKDF-SHA-256 over the full handshake transcript');
    secRow(crypt, 'Sizes', 'fixed 3,176-byte header · padding to 1 KB');
    secRow(crypt, 'Safety code', '60 digits · 5,200 × SHA-512 per person');
    secRow(crypt, 'Room key', '256-bit random' + (state.room ? ' · secret never sent to the server' : ''));
    if (state.keep) secRow(crypt, 'On this device', 'AES-256-GCM vault · ' + (state.vault && state.vault.bio ? (NATIVE ? 'Face ID (iOS keychain) or ' : 'Face ID (passkey) or ') : '') + 'passphrase, PBKDF2 600,000 rounds');

    if (state.id) {
      const me = secBlock('Your keys (public key IDs)');
      secRow(me, 'Identity X25519', await keyId(state.id.xPub));
      secRow(me, 'Identity ML-KEM-1024', await keyId(state.id.qek));
      if (state.eph) secRow(me, 'Handshake key', await keyId(state.eph.xPub), true);
    }

    const ready = [...state.peers.values()].filter((p) => p.ready && p.r);
    for (const p of ready) {
      const b = secBlock(p.nick + (state.verified.has(p.idKey) ? '  ✓ verified' : ''));
      const r = p.r;
      secRow(b, 'Session', 'hybrid PQ handshake complete · key confirmed', true);
      secRow(b, 'Current ratchet key', await keyId(r.dhs.xPub), true);
      secRow(b, 'Their ratchet key', await keyId(r.dhr.x), true);
      secRow(b, 'Ratchet steps', String(p.steps || 0) + ' · last re-key ' + ago(p.rekeyAt), true);
      secRow(b, 'Message keys used', (p.tx || 0) + ' sent · ' + (p.rx || 0) + ' received', true);
      secRow(b, 'Forward secrecy', 'each key deleted after use');
    }
    if (!ready.length) secRow(secBlock('Contacts'), 'Sessions', 'none yet: invite someone by QR code');

    const cs = await callStats();
    if (cs && cs.length) {
      const b = secBlock('Call (live from WebRTC)');
      for (const c of cs) {
        const t = c.tr || {};
        secRow(b, c.nick, [t.tlsVersion ? 'DTLS ' + ({ FEFD: '1.2', FEFC: '1.3' }[t.tlsVersion] || t.tlsVersion) : 'DTLS', t.dtlsCipher, t.srtpCipher].filter(Boolean).join(' · '), true);
        secRow(b, 'Route', c.relay ? 'via relay (' + (c.proto || 'udp').toUpperCase() + ') · your IP address hidden from the other side' : c.relay === false ? 'direct' : 'connecting …', true);
      }
      secRow(b, 'Signalling', 'only inside the end-to-end channel');
    }
    if (my === secGen && !$('sec').hidden) $('sec-body').replaceChildren(...secBox.childNodes);
  }
  function showSecurity() {
    $('sec').hidden = false;
    $('sec-close').focus();
    renderSecurity();
    clearInterval(secTimer);
    secTimer = setInterval(renderSecurity, 1000);
  }
  function hideSecurity() {
    clearInterval(secTimer);
    secGen += 1;
    $('sec').hidden = true;
    $('sec-body').replaceChildren();
  }

  // ---------- Anrufe (Sprache, Video, Gruppe bis 4) ----------
  // Medien laufen über WebRTC (DTLS-SRTP). Die Signalisierung (SDP mit DTLS-Fingerprint, ICE)
  // läuft nur über die Ende-zu-Ende-verschlüsselte, authentisierte Ratchet: der Server kann die
  // Medienverschlüsselung nicht unterwandern. Verbindung nur über das Relay (TURN), damit sich
  // die Teilnehmer gegenseitig keine IP-Adressen zeigen. Gruppen: jede Person mit jeder (Mesh).
  const MAX_CALL = 4;
  const RING_MS = 45000;
  const RING_PUSH_MS = 60000; // länger, wenn per VoIP-Push geweckt wird: Entsperren mit Face ID dauert
  const CID_RE = /^[0-9a-f]{32}$/;
  let call = null;
  let ring = null;
  let turnWait = null;

  function getTurn() {
    return new Promise((resolve) => {
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return resolve(null);
      const t = setTimeout(() => { turnWait = null; resolve(null); }, 5000);
      turnWait = (msg) => { clearTimeout(t); turnWait = null; resolve(msg); };
      state.ws.send(JSON.stringify({ type: 'turn' }));
    });
  }
  async function rtcConfig() {
    const t = await getTurn();
    if (t && Array.isArray(t.urls) && t.urls.length && typeof t.username === 'string' && typeof t.credential === 'string') {
      return { iceServers: [{ urls: t.urls, username: t.username, credential: t.credential }], iceTransportPolicy: 'relay', bundlePolicy: 'max-bundle' };
    }
    // Ohne Relay nur in der lokalen Entwicklung: direkte Verbindungen.
    // Nicht in der iOS-App: dort heisst die Herkunft ebenfalls localhost (capacitor://localhost).
    if (location.protocol === 'http:' && (location.hostname === 'localhost' || location.hostname === '127.0.0.1' || location.hostname.endsWith('.localhost'))) return { iceServers: [] };
    return null;
  }
  async function getMedia(video) {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) { toast('This browser cannot make calls.'); return null; }
    try {
      return await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
        video: video ? { facingMode: 'user', width: { ideal: 640 }, height: { ideal: 480 } } : false,
      });
    } catch (e) {
      const what = video ? 'camera and microphone' : 'microphone';
      const n = e && e.name;
      const mac = /Macintosh/.test(navigator.userAgent) && !('ontouchend' in document);
      let why;
      if (n === 'NotAllowedError' || n === 'SecurityError') {
        why = 'Access to the ' + what + ' is blocked. Allow it for ' + location.hostname + ' in the browser (lock or settings icon next to the address)' +
          (mac ? ', and for your browser under System Settings › Privacy & Security › ' + (video ? 'Camera and Microphone' : 'Microphone') : '') +
          (/iPhone|iPad/.test(navigator.userAgent) ? ', or under Settings › Safari › Camera / Microphone' : '') + '. Then try again.';
      } else if (n === 'NotFoundError' || n === 'OverconstrainedError') why = 'No ' + what + ' found on this device.';
      else if (n === 'NotReadableError' || n === 'AbortError') why = 'The ' + (video ? 'camera' : 'microphone') + ' is in use by another app. Close it and try again.';
      else why = 'Could not start the ' + what + (n ? ' (' + n + ')' : '') + '.';
      toast(why, 9000);
      return null;
    }
  }
  const callable = () => [...state.peers.values()].filter((p) => p.ready && p.r && !state.blocked.has(p.idKey) && !isUBlocked(p.idKey) && !state.held.has(p.idKey) && !state.own.has(p.idKey));

  function newCall(cid, host, video, cfg, local) {
    return { cid, host, video, cfg, local, members: new Set([state.myId]), pcs: new Map(), early: new Map(), rung: new Set(), muted: false, camOff: false };
  }

  async function startCall(video) {
    if (call || ring) return;
    const peers = callable();
    const away = offTargets().filter(([k]) => !state.own.has(k));
    if (!peers.length && !away.length) { toast('Nobody in the room to call yet.'); return; }
    const gen = startRec.gen; // «away» und pagehide zählen startRec.gen hoch
    const local = await getMedia(video);
    if (!local) return;
    if (gen !== startRec.gen) { local.getTracks().forEach((t) => t.stop()); return; } // Chat inzwischen verlassen
    startRec.callLocal = local; // so stoppt «away» das Mikrofon schon während der TURN-Anfrage
    const cfg = await rtcConfig();
    if (startRec.callLocal === local) startRec.callLocal = null;
    if (gen !== startRec.gen) { local.getTracks().forEach((t) => t.stop()); return; }
    if (!cfg || call || ring) { local.getTracks().forEach((t) => t.stop()); if (!cfg) toast('Calls are unavailable right now. Try again shortly.'); return; }
    call = newCall(hex(rand(16)), state.myId, video, cfg, local);
    showCall();
    for (const p of peers) { call.rung.add(p.id); sendTo(p, { k: 'call', op: 'ring', cid: call.cid, video: !!video }); }
    // Abwesende Geräte: verschlüsselter Klingel-Hinweis ins Postfach, der Server weckt per VoIP-Push.
    // Kommt das Gerät dann online, klingelt es direkt (afterReady).
    // w: zufällige Kennung dieses Anrufs. Sie geht im Weck-Push mit (sagt Apple und dem Server nichts) und im
    // verschlüsselten Klingeln; so nimmt die iOS-Anrufanzeige genau diesen Anruf an, keinen anderen.
    if (away.length) { call.pushed = true; call.wake = hex(rand(16)); call.away = away.map(([, p]) => p.a); sendOff({ k: 'call', op: 'ring', cid: call.cid, video: !!video, w: call.wake }, away, true); }
    call.ringTimer = setTimeout(() => { if (call && call.members.size === 1) { system(['No answer.']); endCall(); } }, away.length ? RING_PUSH_MS : RING_MS);
    updateCallStatus();
  }

  async function acceptRing(video) {
    const r = ring;
    if (!r) return;
    stopRing(false, true);
    const host = state.peers.get(r.from);
    if (!host || !host.ready) return;
    acceptRing.cid = r.cid; acceptRing.from = r.from; acceptRing.local = null;
    const local = await getMedia(video);
    if (!local) { if (acceptRing.cid === r.cid) acceptRing.cid = null; sendTo(host, { k: 'call', op: 'decline', cid: r.cid }); return; }
    // Inzwischen aufgelegt, Anrufer weg oder Chat verlassen: Mikrofon sofort wieder aus, keine Anrufansicht.
    const stale = () => acceptRing.cid !== r.cid || state.peers.get(r.from) !== host;
    if (stale()) { local.getTracks().forEach((t) => t.stop()); return; }
    acceptRing.local = local; // so kann ein Auflegen während der TURN-Anfrage das Mikrofon sofort stoppen
    const cfg = await rtcConfig();
    if (stale()) { local.getTracks().forEach((t) => t.stop()); acceptRing.local = null; return; }
    acceptRing.cid = null; acceptRing.local = null;
    if (!cfg || call) { local.getTracks().forEach((t) => t.stop()); if (!cfg) toast('Calls are unavailable right now.'); sendTo(host, { k: 'call', op: 'decline', cid: r.cid }); return; }
    call = newCall(r.cid, r.from, video, cfg, local);
    call.members.add(r.from);
    for (const p of state.peers.values()) if (p.ready && state.own.has(p.idKey)) sendTo(p, { k: 'answered', cid: r.cid });
    showCall();
    sendTo(host, { k: 'call', op: 'accept', cid: r.cid });
    updateCallStatus();
  }
  function declineRing() {
    const r = ring;
    if (!r) return;
    stopRing(false);
    const host = state.peers.get(r.from);
    if (host) sendTo(host, { k: 'call', op: 'decline', cid: r.cid });
  }

  function broadcastMembers() {
    const ids = [...call.members];
    for (const id of ids) {
      if (id === state.myId) continue;
      const p = state.peers.get(id);
      if (p) sendTo(p, { k: 'call', op: 'members', cid: call.cid, ids });
    }
    onMembers(ids);
  }
  function onMembers(ids) {
    const list = ids.filter((id) => typeof id === 'string' && ID_RE.test(id)).slice(0, MAX_CALL);
    if (!list.includes(state.myId)) return;
    for (const id of list) {
      if (id === state.myId) continue;
      const p = state.peers.get(id);
      if (!p || !p.ready || state.blocked.has(p.idKey) || isUBlocked(p.idKey) || state.held.has(p.idKey)) continue;
      call.members.add(id);
      if (!call.pcs.has(id)) {
        const c = makePc(p);
        if (state.myId < id) offer(p, c); // feste Rolle pro Paar: kein gleichzeitiges Anbieten
        const early = call.early.get(id);
        call.early.delete(id);
        if (early) for (const m of early) onCallSignal(p, m);
      }
    }
    updateCallStatus();
  }

  function makePc(peer) {
    const pc = new RTCPeerConnection(call.cfg);
    const c = { pc, peer, tile: addTile(peer), pending: [], remoteSet: false };
    call.pcs.set(peer.id, c);
    const a = call.local.getAudioTracks()[0];
    const v = call.local.getVideoTracks()[0];
    if (a) pc.addTrack(a, call.local); else pc.addTransceiver('audio', { direction: 'recvonly' });
    // Video-Kanal immer sendebereit: so lässt sich die Kamera mitten im Gespräch zuschalten
    // (replaceTrack), ohne die Verbindung neu auszuhandeln.
    if (v) pc.addTrack(v, call.local); else pc.addTransceiver('video', { direction: 'sendrecv' });
    const cid = call.cid;
    pc.onicecandidate = (e) => {
      if (e.candidate && call && call.cid === cid) sendTo(peer, { k: 'call', op: 'ice', cid, c: e.candidate.toJSON() });
    };
    pc.ontrack = (e) => {
      // Ton und Bild in einem Stream sammeln: Spuren ohne Stream-Zuordnung (zugeschaltete Kamera)
      // dürfen den Ton nicht verdrängen.
      const stream = c.stream || (c.stream = new MediaStream());
      for (const t of stream.getTracks()) if (t.kind === e.track.kind && t !== e.track) stream.removeTrack(t);
      if (!stream.getTracks().includes(e.track)) stream.addTrack(e.track);
      if (c.tile.video.srcObject !== stream) c.tile.video.srcObject = stream;
      c.tile.video.play().catch(() => {});
      const showVideo = () => c.tile.el.classList.toggle('has-video', stream.getVideoTracks().some((t) => !t.muted && t.readyState === 'live'));
      e.track.onunmute = showVideo;
      e.track.onmute = showVideo;
      showVideo();
    };
    pc.onconnectionstatechange = () => {
      if (!call || call.pcs.get(peer.id) !== c) return;
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') leaveMember(peer.id, ' lost the connection.');
      updateCallStatus();
    };
    return c;
  }
  async function offer(peer, c) {
    try {
      const o = await c.pc.createOffer();
      await c.pc.setLocalDescription(o);
      sendTo(peer, { k: 'call', op: 'sdp', cid: call.cid, sdp: { type: o.type, sdp: o.sdp } });
    } catch { leaveMember(peer.id, ' could not be connected.'); }
  }

  function onCall(peer, m) {
    if (typeof m.cid !== 'string' || !CID_RE.test(m.cid) || typeof m.op !== 'string') return;
    if (state.blocked.has(peer.idKey) || state.held.has(peer.idKey)) return;
    const mine = call && call.cid === m.cid;
    switch (m.op) {
      case 'ring':
        if (typeof RTCPeerConnection !== 'function') {
          sendTo(peer, { k: 'call', op: 'decline', cid: m.cid });
          system(['Missed call from ', { b: peer.nick }, '. This browser cannot take calls.']);
          return;
        }
        if (call || ring) { sendTo(peer, { k: 'call', op: 'busy', cid: m.cid }); return; }
        ring = { cid: m.cid, from: peer.id, video: !!m.video, w: typeof m.w === 'string' && /^[0-9a-f]{32}$/.test(m.w) ? m.w : null, timer: setTimeout(() => { stopRing(true); }, RING_MS) };
        showRing(peer, !!m.video);
        return;
      case 'accept':
        if (!mine || call.host !== state.myId || !call.rung.has(peer.id)) return;
        if (call.members.size >= MAX_CALL) { sendTo(peer, { k: 'call', op: 'full', cid: m.cid }); return; }
        clearTimeout(call.ringTimer);
        call.answered = true;
        call.rung.delete(peer.id);
        call.members.add(peer.id);
        broadcastMembers();
        return;
      case 'members':
        if (mine && call.host === peer.id && Array.isArray(m.ids)) onMembers(m.ids);
        return;
      case 'sdp':
      case 'ice':
        if (mine) onCallSignal(peer, m);
        return;
      case 'hangup':
        if (acceptRing.cid === m.cid && acceptRing.from === peer.id) { acceptRing.cid = null; if (acceptRing.local) { acceptRing.local.getTracks().forEach((t) => t.stop()); acceptRing.local = null; } } // aufgelegt, während wir annehmen: Mikrofon sofort aus
        if (ring && ring.cid === m.cid && ring.from === peer.id) { stopRing(true); return; }
        if (mine) leaveMember(peer.id, ' left the call.');
        return;
      case 'busy':
      case 'decline':
        if (mine && call.host === state.myId && call.rung.delete(peer.id)) {
          system([{ b: peer.nick }, m.op === 'busy' ? ' is busy.' : ' declined the call.']);
          if (call.members.size === 1 && !call.rung.size) endCall();
        }
        return;
      case 'full':
        if (mine && call.host === peer.id) { toast('The call is full (4 people).'); endCall(); }
        return;
    }
  }

  async function onCallSignal(peer, m) {
    let c = call.pcs.get(peer.id);
    if (!c) {
      // Signal vor der Teilnehmerliste: kurz zurückhalten (höchstens 40 pro Person).
      const q = call.early.get(peer.id) || [];
      if (q.length < 40 && call.early.size < MAX_CALL) { q.push(m); call.early.set(peer.id, q); }
      return;
    }
    try {
      if (m.op === 'sdp') {
        const s = m.sdp;
        if (!s || typeof s.sdp !== 'string' || s.sdp.length > 20000) return;
        // Rollenregel: nur die kleinere Verbindungs-ID bietet an.
        if (s.type === 'offer' ? !(peer.id < state.myId) : s.type === 'answer' ? !(state.myId < peer.id) : true) return;
        await c.pc.setRemoteDescription({ type: s.type, sdp: s.sdp });
        c.remoteSet = true;
        for (const cand of c.pending.splice(0)) await c.pc.addIceCandidate(cand).catch(() => {});
        if (s.type === 'offer') {
          const a = await c.pc.createAnswer();
          await c.pc.setLocalDescription(a);
          sendTo(peer, { k: 'call', op: 'sdp', cid: call.cid, sdp: { type: a.type, sdp: a.sdp } });
        }
      } else {
        const x = m.c;
        if (!x || typeof x.candidate !== 'string' || x.candidate.length > 1000) return;
        const cand = { candidate: x.candidate, sdpMid: typeof x.sdpMid === 'string' ? x.sdpMid.slice(0, 16) : null,
          sdpMLineIndex: Number.isInteger(x.sdpMLineIndex) ? x.sdpMLineIndex : null };
        if (!c.remoteSet) { if (c.pending.length < 40) c.pending.push(cand); return; }
        await c.pc.addIceCandidate(cand).catch(() => {});
      }
    } catch { /* ungültige Beschreibung: Verbindung zu dieser Person scheitert, die anderen laufen weiter */ }
  }

  function leaveMember(id, why) {
    if (!call) return;
    const c = call.pcs.get(id);
    const p = state.peers.get(id);
    if (c) { try { c.pc.close(); } catch {} c.tile.el.remove(); call.pcs.delete(id); }
    const was = call.members.delete(id);
    call.early.delete(id);
    if (was && why && p) system([{ b: p.nick }, why]);
    // Allein übrig: Anruf beenden (ausser der Anrufende wartet noch auf die erste Antwort).
    if (call.members.size <= 1 && (call.host !== state.myId || call.answered)) { endCall(); return; }
    updateCallStatus();
  }

  function endCall(quiet) {
    if (!call) return;
    const c0 = call;
    call = null;
    clearTimeout(c0.ringTimer);
    const notify = new Set([...c0.members, ...(c0.host === state.myId ? c0.rung : [])]);
    for (const id of notify) {
      if (id === state.myId) continue;
      const p = state.peers.get(id);
      if (p) sendTo(p, { k: 'call', op: 'hangup', cid: c0.cid });
    }
    // Per Weckruf geklingelte Geräte: Anrufanzeige dort beenden, wenn noch niemand angenommen hat.
    if (c0.host === state.myId && c0.away && !c0.answered && state.ws && state.ws.readyState === WebSocket.OPEN) {
      for (const a of c0.away) try { state.ws.send(JSON.stringify({ type: 'ringcancel', to: a, w: c0.wake })); } catch {}
    }
    for (const c of c0.pcs.values()) { try { c.pc.close(); } catch {} }
    c0.local.getTracks().forEach((t) => t.stop());
    $('call-grid').replaceChildren();
    $('call').hidden = true;
    toParent({ type: 'call', on: false });
    if (!quiet) system(['Call ended.']);
  }

  // ---------- Anruf-Oberfläche ----------
  function addTile(peer) {
    const el = document.createElement('div');
    el.className = 'tile';
    const video = document.createElement('video');
    video.autoplay = true;
    video.playsInline = true;
    if (!peer) video.muted = true; // eigenes Bild ohne Ton
    const name = el.appendChild(document.createElement('div'));
    name.className = 'tile-name';
    name.textContent = peer ? peer.nick + (state.verified.has(peer.idKey) ? ' ✓' : '') : 'You';
    el.prepend(video);
    $('call-grid').append(el);
    return { el, video };
  }
  function showCall() {
    $('call-grid').replaceChildren();
    const me = addTile(null);
    me.el.classList.add('me');
    me.video.srcObject = call.local;
    me.el.classList.toggle('has-video', call.local.getVideoTracks().length > 0);
    const hasCam = call.local.getVideoTracks().length > 0;
    $('call-cam').hidden = false;
    $('call-cam').classList.toggle('active', !hasCam);
    $('call-mute').querySelector('.cb-l').textContent = 'Mute';
    $('call-cam').querySelector('.cb-l').textContent = hasCam ? 'Camera off' : 'Camera on';
    $('call').hidden = false;
    toParent({ type: 'call', on: true });
  }
  function updateCallStatus() {
    if (!call) return;
    const n = [...call.pcs.values()].filter((c) => c.pc.connectionState === 'connected').length;
    $('call-status').textContent = n ? n + 1 + ' in call · end-to-end' : call.host === state.myId && call.members.size === 1 ? 'Ringing …' : 'Connecting …';
    $('call-grid').dataset.n = String(call.pcs.size + 1);
  }
  function showRing(peer, video) {
    $('ring-text').textContent = peer.nick + (state.verified.has(peer.idKey) ? ' ✓' : '') + (video ? ' is video calling' : ' is calling');
    $('ring-init').textContent = initials(peer.nick);
    let hue = 0;
    for (const ch of String(peer.nick || '')) hue = (hue * 31 + ch.codePointAt(0)) % 360;
    $('ring-avatar').style.setProperty('--hue', String(hue));
    $('ring').hidden = false;
    if (navigator.vibrate) navigator.vibrate([300, 200, 300, 200, 300]);
    toParent({ type: 'ring', text: $('ring-text').textContent, w: (ring && ring.w) || undefined });
  }
  function stopRing(missed, accepting) {
    if (!ring) return;
    const r = ring;
    ring = null;
    clearTimeout(r.timer);
    $('ring').hidden = true;
    if (navigator.vibrate) navigator.vibrate(0);
    toParent({ type: 'ringstop', accepting: !!accepting });
    const p = state.peers.get(r.from);
    if (missed && p) system(['Missed call from ', { b: p.nick }, '.']);
  }
  // Sprachanruf → Video: Kamera holen und in jede bestehende Verbindung einsetzen.
  async function addCamera() {
    const c0 = call; // die Kamera gehört zu genau diesem Gespräch
    if (!c0 || c0.camBusy) return;
    c0.camBusy = true;
    try {
      let s;
      try { s = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'user', width: { ideal: 640 }, height: { ideal: 480 } } }); }
      catch { toast('The camera is not available. Allow it in Settings › Tikho › Camera.'); return; }
      if (call !== c0) { s.getTracks().forEach((t) => t.stop()); return; } // Gespräch inzwischen beendet oder gewechselt
      const track = s.getVideoTracks()[0];
      call.local.addTrack(track);
      for (const c of call.pcs.values()) {
        const tx = c.pc.getTransceivers().find((t) => t.receiver && t.receiver.track && t.receiver.track.kind === 'video');
        if (tx && tx.sender) {
          try {
            if (tx.direction === 'recvonly' || tx.direction === 'inactive') tx.direction = 'sendrecv'; // ältere Gegenstelle
            await tx.sender.replaceTrack(track);
          } catch {}
          if (call !== c0) return; // während der Übergabe aufgelegt: endCall hat die Spur (in c0.local) schon gestoppt
        }
      }
      if (call !== c0) return; // aufgelegt: Spur mit c0.local schon gestoppt
      const me = $('call-grid').querySelector('.tile.me');
      if (me) { me.querySelector('video').srcObject = c0.local; me.classList.add('has-video'); }
      c0.camOff = false;
      $('call-cam').classList.remove('active');
      $('call-cam').querySelector('.cb-l').textContent = 'Camera off';
    } finally { c0.camBusy = false; }
  }
  function setupCallUi() {
    // Ohne WebRTC (Tor Browser schaltet es zum Schutz der IP ab) keine Anrufknöpfe anbieten, die nur scheitern.
    if (typeof RTCPeerConnection !== 'function' || !navigator.mediaDevices) { $('call-btn').hidden = true; $('video-btn').hidden = true; }
    $('call-btn').addEventListener('click', () => startCall(false));
    $('video-btn').addEventListener('click', () => startCall(true));
    $('ring-audio').addEventListener('click', () => acceptRing(false));
    $('ring-video').addEventListener('click', () => acceptRing(true));
    $('ring-decline').addEventListener('click', declineRing);
    $('call-end').addEventListener('click', () => endCall());
    $('call-mute').addEventListener('click', () => {
      if (!call) return;
      call.muted = !call.muted;
      call.local.getAudioTracks().forEach((t) => { t.enabled = !call.muted; });
      $('call-mute').querySelector('.cb-l').textContent = call.muted ? 'Unmute' : 'Mute';
      $('call-mute').classList.toggle('active', call.muted);
    });
    $('call-cam').addEventListener('click', async () => {
      if (!call) return;
      if (!call.local.getVideoTracks().length) { await addCamera(); return; }
      call.camOff = !call.camOff;
      call.local.getVideoTracks().forEach((t) => { t.enabled = !call.camOff; });
      $('call-cam').querySelector('.cb-l').textContent = call.camOff ? 'Camera on' : 'Camera off';
      $('call-cam').classList.toggle('active', call.camOff);
    });
  }

  // ---------- Panik ----------
  // Löscht Schlüssel und Inhalte dieser Seite. Browser-Verlauf, Screenshots oder
  // Tastatur-Lernspeicher kann eine Webseite nicht löschen.
  function panic(fromParent) {
    if (state.keep && fromParent !== true) toParent({ type: 'panic' });
    state.closing = true;
    try { if (call) endCall(true); if (ring) stopRing(false); } catch {}
    try { if (state.ws) { state.ws.onclose = null; state.ws.onmessage = null; state.ws.close(); } } catch {}
    for (const p of state.peers.values()) {
      if (p.r) { dropEph(p.r.dhs); wipe(p.r.rk); p.r = null; }
      dropEph(p.myEph);
    }
    state.peers.clear();
    if (state.eph) wipe(state.eph.dk);
    (state.oldEph || []).forEach((k) => wipe(k.dk));
    (state.zombies || new Map()).forEach((z) => burn(z));
    if (state.secret) state.secret.fill(0);
    if (state.id) wipe(state.id.qdk);
    if (state.room) wipe(state.room.pairSalt);
    state.cred = null;
    Object.keys(state).forEach((k) => { state[k] = null; });
    document.body.replaceChildren();
    location.replace('about:blank');
  }

  init();
})();
