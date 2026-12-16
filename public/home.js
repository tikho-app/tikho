'use strict';
// Tikho by SIERRASIX – Chat-Liste mit verschlüsseltem Tresor auf dem Gerät
//
//  - Tresor in IndexedDB. Jeder Eintrag ist mit AES-256-GCM unter dem Tresorschlüssel (VK,
//    256 Bit Zufall) verschlüsselt und an seinen Namen gebunden (AAD).
//  - VK liegt nur eingewickelt vor: unter der Passphrase (PBKDF2-SHA-256, 600 000 Runden)
//    und optional unter einem Passkey mit PRF-Erweiterung (Face ID, Touch ID, Fingerabdruck).
//    Das PRF-Geheimnis gibt der Authenticator nur nach Benutzerprüfung heraus; je nach Plattform genügt
//    dafür auch der Gerätecode, und synchronisierte Passkeys gibt es auf allen Geräten des Kontos.
//  - Gespeichert werden Räume (Geheimnis, Zugangsschlüssel, Identität, Name, geprüfte
//    Kontakte) und, je nach Einstellung «Keep history», der Verlauf mit Anhängen; alles verschlüsselt im Tresor.
//  - Jeder Raum läuft als eigene Seite in einem Rahmen mit eigenem Zustand und eigener Verbindung;
//    mehrere Räume bleiben gleichzeitig verbunden. Die Rahmen sind gleicher Herkunft wie die Liste:
//    das ist Ordnung, keine Sicherheitsgrenze (alles stammt vom selben Server).
//  - Sperren lädt die Seite neu: alle Schlüssel und Inhalte verschwinden aus dem Speicher.

(() => {
  if (window.parent !== window) return; // im Raum-Rahmen nichts tun
  const subtle = crypto.subtle;
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const $ = (id) => document.getElementById(id);
  const ITER = 600000;
  const AUTOLOCK_MS = 5 * 60 * 1000;
  const MAX_LIVE = 12; // so viele Räume gleichzeitig verbunden
  const VAULT_AAD = enc.encode('cipher-vault-v1');

  const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  const wipe = (b) => { if (b && b.fill) b.fill(0); };
  const b64u = {
    enc(b) { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); },
    dec(s) { const t = atob(s.replace(/-/g, '+').replace(/_/g, '/')); const o = new Uint8Array(t.length); for (let i = 0; i < t.length; i++) o[i] = t.charCodeAt(i); return o; },
  };
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const cleanName = (s) => String(s || '').normalize('NFKC').replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁠-⁯﻿]/g, '').replace(/\s+/g, ' ').trim().slice(0, 40);

  // ---------- IndexedDB ----------
  let dbp = null;
  // Notfall-Löschen läuft: keine Datenbank mehr öffnen, sonst legt ein später Speichervorgang sie neu an.
  let erasing = false;
  function db() {
    if (erasing) return Promise.reject(new Error('erasing'));
    if (!dbp) dbp = new Promise((res, rej) => {
      const r = indexedDB.open('cipher-vault', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => { r.result.onversionchange = () => r.result.close(); res(r.result); };
      r.onerror = () => rej(r.error);
    });
    return dbp;
  }
  async function tx(mode, fn) {
    const d = await db();
    return new Promise((res, rej) => {
      const t = d.transaction('kv', mode);
      const out = fn(t.objectStore('kv'));
      t.oncomplete = () => res(out && 'result' in out ? out.result : undefined);
      t.onerror = () => rej(t.error);
      t.onabort = () => rej(t.error);
    });
  }
  const kvGet = (k) => tx('readonly', (s) => s.get(k));
  const kvPut = (k, v) => tx('readwrite', (s) => s.put(v, k));
  const kvDel = (k) => tx('readwrite', (s) => s.delete(k));
  const kvKeys = () => tx('readonly', (s) => s.getAllKeys());

  // ---------- Kryptografie ----------
  async function aesKey(raw) { return subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']); }
  async function seal(key, bytes, aad) {
    const iv = rand(12);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, bytes));
    return { iv: b64u.enc(iv), ct: b64u.enc(ct) };
  }
  async function unseal(key, box, aad) {
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: b64u.dec(box.iv), additionalData: aad }, key, b64u.dec(box.ct)));
  }
  async function passKek(pass, salt) {
    const pw = await subtle.importKey('raw', enc.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
    const bits = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, pw, 256));
    const k = await aesKey(bits);
    wipe(bits);
    return k;
  }
  async function prfKek(secret, salt) {
    const base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
    const bits = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('cipher-vault-prf-v1') }, base, 256));
    const k = await aesKey(bits);
    wipe(bits);
    return k;
  }

  // ---------- Zustand ----------
  // Als App installieren: Chrome/Edge liefern das Ereignis, Safari braucht die Menü-Anleitung.
  let installEvt = null;
  const standalone = () => location.protocol === 'capacitor:' || matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvt = e; });
  window.addEventListener('appinstalled', () => { installEvt = null; const b = document.getElementById('h-install'); if (b) b.hidden = true; });
  // Tor Browser: Onion-Adresse, oder Firefox ohne WebRTC (Tor Browser schaltet es ab). Dort löscht der
  // Browser beim Schliessen alle Website-Daten, also auch den Tresor: vorher sagen, nicht hinterher.
  const torLike = () => /\.onion$/.test(location.hostname) || (/Firefox\//.test(navigator.userAgent) && typeof RTCPeerConnection !== 'function');
  function installHelp() {
    const ua = navigator.userAgent;
    const ios = /iPhone|iPad/.test(ua) || (/Macintosh/.test(ua) && 'ontouchend' in document);
    const chromium = /Chrome\/|Edg\//.test(ua) && !/CriOS|EdgiOS/.test(ua);
    if (ios) return 'In Safari: tap the Share button, then «Add to Home Screen». Open Tikho from the new icon.';
    if (/Android/.test(ua) && /Chrome\//.test(ua)) return 'In Chrome: tap the ⋮ menu, then «Install app» or «Add to Home screen». Open Tikho from the new icon.';
    if (chromium) return 'In Chrome: open the ⋮ menu › «Cast, save and share» › «Install page as app». In Edge: ⋯ › Apps › «Install this site as an app».';
    if (/Safari\//.test(ua) && /Macintosh/.test(ua)) return 'In Safari: menu File › «Add to Dock». Tikho then opens in its own window.';
    if (/Firefox\//.test(ua)) return 'Firefox on the desktop cannot install web apps. Use Chrome, Edge or Safari, or keep a bookmark.';
    return 'Use your browser menu: «Install app» or «Add to Home Screen».';
  }
  async function install() {
    if (installEvt) {
      const e = installEvt; installEvt = null;
      e.prompt();
      try { await e.userChoice; } catch {}
      return;
    }
    $('h-install-help').textContent = installHelp();
    $('h-install-help').hidden = false;
  }

  const v = {
    meta: null, vkRaw: null, vk: null, profile: null,
    rooms: new Map(), // lid -> Datensatz (entschlüsselt, nur im Speicher)
    frames: new Map(), // lid -> {iframe, online, unread}
    active: null, invite: null, quick: null, hiddenAt: 0, saveTimers: new Map(), ringLid: null,
    link: null, linkIn: null, tickets: new Map(), joinWait: new Map(), filter: 'all',
  };

  async function boot(invite, quick) {
    if (invite && invite.link) { v.linkIn = invite; invite = null; }
    v.invite = invite;
    v.quick = quick;
    let meta = null;
    // Ein Notfall-Löschen ist nicht fertig geworden: jetzt zu Ende führen, bevor irgendetwas anderes passiert.
    let pending = false;
    try { pending = localStorage.getItem(ERASE_KEY) === '1'; } catch {}
    if (pending) {
      if (await eraseAll()) return;
      // Noch nicht fertig: weder Entsperren noch Neueinrichtung anbieten, nur erneut versuchen.
      showEraseWait();
      return;
    }
    try { meta = await kvGet('meta'); } catch { return quick(); } // kein IndexedDB (z. B. privater Modus)
    v.meta = meta || null;
    await nativeBioInit();
    if (NATIVE) window.Capacitor.nativePromise('CipherRing', 'stop', {}).catch(() => {}); // klingelt nach einem Neuladen nicht weiter
    $('home').hidden = false;
    bindUi();
    // Nur ein Fenster darf den Tresor offen haben oder anlegen (sonst trennen sich die Verbindungen
    // gegenseitig, oder zwei Fenster legen zwei Tresore übereinander an).
    if (navigator.locks) {
      const got = await new Promise((res) => {
        navigator.locks.request('cipher-vault', { ifAvailable: true }, (lock) => {
          res(!!lock);
          return lock ? new Promise(() => {}) : undefined;
        });
      });
      if (!got) return view('h-busy');
    }
    if (!v.meta && v.linkIn) { const l = v.linkIn; v.linkIn = null; return startFreshLink(l); }
    if (!v.meta) return view(invite ? 'h-welcome-invite' : tourSeen() ? 'h-welcome' : 'h-tour');
    showLock();
  }

  // Zurück-Pfeil in der App-Leiste: löst den Zurück-/Abbrechen-Knopf der jeweiligen Ansicht aus.
  const BACK = { 'h-settings': 'h-settings-back', 'h-name': 'h-name-cancel', 'h-edit': 'h-edit-cancel', 'h-link-in': 'h-link-in-back', 'h-link-out': 'h-link-out-cancel', 'h-link-run': 'h-link-run-cancel', 'h-link-pass': 'h-link-pass-cancel', 'h-reauth': 'h-reauth-cancel', 'h-create': 'h-create-back', 'h-add': 'h-add-cancel' };
  // Übergänge wie in iOS: tiefer hinein schiebt von rechts, zurück von links, Entsperren blendet auf.
  const TOP = new Set(['h-list', 'h-tour', 'h-welcome', 'h-welcome-invite', 'h-lock', 'h-busy']);
  function viewAnim(id, prev) {
    const sec = $(id);
    if (!sec || !prev || prev === id && !v.fromChat) return;
    const cls = v.fromChat ? 'hv-back' : prev === 'h-lock' && id === 'h-list' ? 'hv-unlock' : TOP.has(prev) && !TOP.has(id) ? 'hv-fwd' : !TOP.has(prev) && TOP.has(id) ? 'hv-back' : 'hv-fade';
    v.fromChat = false;
    sec.classList.remove('hv-fwd', 'hv-back', 'hv-unlock', 'hv-fade');
    void sec.offsetWidth;
    sec.classList.add(cls);
    setTimeout(() => sec.classList.remove(cls), 600);
  }
  function view(id) {
    viewAnim(id, v.view);
    if (id === 'h-create') { $('h-nick-row').hidden = !!v.temp; $('h-link-lead').hidden = !v.temp; }
    for (const s of document.querySelectorAll('#home .hv')) s.hidden = s.id !== id;
    v.view = id;
    document.body.dataset.view = id;
    $('h-appbar-actions').hidden = id !== 'h-list';
    $('h-back').hidden = !(BACK[id] && $(BACK[id]) && !$(BACK[id]).hidden);
    // Kleiner Titel in der Leiste, sobald der grosse Titel hinausgescrollt ist (wie in iOS)
    const h1 = $(id) && $(id).querySelector('h1');
    $('h-appbar-title').textContent = h1 ? h1.textContent.trim() : '';
    compactBar();
    const f = $(id) && $(id).querySelector('input:not([type=hidden])');
    if (f && !matchMedia('(pointer: coarse)').matches) setTimeout(() => f.focus(), 0);
  }

  function compactBar() {
    const sec = v.view && $(v.view);
    const h1 = sec && sec.querySelector('h1');
    const bar = $('h-appbar');
    const on = !!h1 && h1.getBoundingClientRect().bottom < bar.getBoundingClientRect().bottom + 4;
    bar.classList.toggle('compact', on);
  }
  addEventListener('scroll', compactBar, { passive: true });

  function toast(text, ms) {
    const t = $('toast');
    t.textContent = text;
    t.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { t.hidden = true; }, ms || 3200);
  }

  function busy(btn, on, label) {
    btn.disabled = on;
    if (label) btn.textContent = label;
  }

  // ---------- Einrichten ----------
  async function createVault(e) {
    e.preventDefault();
    { let pend = false; try { pend = localStorage.getItem(ERASE_KEY) === '1'; } catch {} if (pend) { showEraseWait(); return; } } // Löschen noch offen: nichts Neues anlegen
    const p1 = $('h-pass1').value;
    const p2 = $('h-pass2').value;
    if (p1.length < 10) return toast('Use at least 10 characters. A few random words are best.');
    if (p1 !== p2) return toast('The two passphrases do not match.');
    if (!$('h-terms').checked) { $('h-terms').setAttribute('aria-invalid', 'true'); $('h-terms').focus(); shake($('h-terms').closest('label')); return toast('Please agree to the Terms of Use first.'); }
    $('h-terms').removeAttribute('aria-invalid');
    const btn = $('h-create-btn');
    busy(btn, true, 'Encrypting …');
    try {
      if (await kvGet('meta')) { location.replace('/app/'); return; } // schon angelegt (anderes Fenster)
      if (v.temp) { await writeVault(p1); $('h-pass1').value = $('h-pass2').value = ''; busy(btn, false, 'Create'); return linkedDone(); }
      await clearLeftovers();
      v.vkRaw = rand(32);
      v.vk = await aesKey(v.vkRaw);
      v.profile = { nick: cleanName($('h-nick').value) || 'Anonymous', dev: { id: hex(rand(12)), name: guessDevName() }, devices: [] };
      await writeVault(p1);
      $('h-pass1').value = $('h-pass2').value = '';
      afterUnlock(true);
    } catch {
      busy(btn, false, 'Create');
      toast('Could not create the vault on this device.');
    }
  }

  // Tresor-Kopf schreiben: der Tresorschlüssel (v.vkRaw), verpackt mit einem Schlüssel aus der Passphrase.
  async function writeVault(pass) {
    const salt = rand(16);
    const kek = await passKek(pass, salt);
    const meta = { v: 1, salt: b64u.enc(salt), iter: ITER, wrap: await seal(kek, v.vkRaw, VAULT_AAD) };
    // Erst das Profil, zuletzt der Tresor-Kopf: Bricht es dazwischen ab, gibt es keinen Tresor ohne Profil.
    await saveProfile();
    await kvPut('meta', meta);
    v.meta = meta; // erst, wenn er wirklich gespeichert ist
  }
  // Reste eines abgebrochenen Verknüpfens (ohne Tresor-Kopf nicht lesbar) entfernen.
  async function clearLeftovers() {
    try { for (const k of await kvKeys()) if (k !== 'meta') await kvDel(k); } catch {}
  }

  // ---------- Entsperren ----------
  function showLock() {
    view('h-lock');
    $('h-lock-invite').hidden = !v.invite;
    $('h-forgot').hidden = false;
    $('h-forgot-box').hidden = true;
    delete $('h-forgot-erase').dataset.armed;
    $('h-forgot-erase').textContent = 'Erase this device and start over';
    // Von Hand gesperrt (Schloss-Knopf): nur noch mit Passphrase, kein Face ID, bis sie einmal
    // eingegeben wurde. Gilt auch nach dem Schliessen der App. Automatisches Sperren: Face ID wie gewohnt.
    const hard = hardLocked();
    $('h-lock-hard').hidden = !hard;
    const pk = hasBio() && !hard;
    $('h-bio-btn').hidden = !pk;
    $('h-bio-btn').textContent = 'Unlock with ' + bioName();
    $('h-lock').classList.toggle('bio', pk);
    if (pk && !matchMedia('(pointer: coarse)').matches) $('h-unlock-pass').focus();
    // Native App: Face ID gleich beim Öffnen anbieten, wie andere iOS-Apps
    if (pk && v.meta && v.meta.nb && !showLock.asked) { showLock.asked = true; setTimeout(unlockBio, 300); }
    if (hard && !matchMedia('(pointer: coarse)').matches) $('h-unlock-pass').focus();
  }
  function shake(node) {
    node.classList.remove('shake');
    void node.offsetWidth;
    node.classList.add('shake');
    if (navigator.vibrate) try { navigator.vibrate(60); } catch {}
  }
  const HARD_KEY = 'sx-hard-lock';
  const ERASE_KEY = 'sx-erase-pending';
  // Einführung beim ersten Start: nur ein Merker "gesehen", sonst nichts gespeichert.
  const TOUR_KEY = 'tikho-tour';
  function tourSeen() { try { return localStorage.getItem(TOUR_KEY) === '1'; } catch { return false; } }
  function tourDone() { try { localStorage.setItem(TOUR_KEY, '1'); } catch {} view('h-welcome'); }
  function tourInit() {
    const track = $('h-tour-track'), dots = [...$('h-tour-dots').children], next = $('h-tour-next');
    const n = dots.length;
    const at = () => Math.round(track.scrollLeft / Math.max(1, track.clientWidth));
    const mark = () => {
      const i = at();
      dots.forEach((d, k) => d.classList.toggle('on', k === i));
      // Nur die sichtbare Folie für Tastatur und Screenreader erreichbar machen
      [...track.children].forEach((sl, k) => { sl.inert = k !== i; sl.setAttribute('aria-hidden', String(k !== i)); });
      const pos = 'Step ' + (i + 1) + ' of ' + n;
      if ($('h-tour-pos').textContent !== pos) $('h-tour-pos').textContent = pos;
      next.textContent = i >= n - 1 ? 'Get started' : 'Next';
    };
    track.addEventListener('scroll', () => requestAnimationFrame(mark), { passive: true });
    next.addEventListener('click', () => {
      const i = at();
      if (i >= n - 1) return tourDone();
      const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
      track.scrollTo({ left: (i + 1) * track.clientWidth, behavior: reduce ? 'auto' : 'smooth' });
    });
    $('h-tour-skip').addEventListener('click', tourDone);
    mark();
  }
  function hardLocked() { try { return localStorage.getItem(HARD_KEY) === '1'; } catch { return false; } }
  function setHardLock(on) { try { if (on) localStorage.setItem(HARD_KEY, '1'); else localStorage.removeItem(HARD_KEY); } catch {} }

  // Notfall-Passphrase: gespeichert ist nur ein PBKDF2-Abdruck (eigenes Salz). Passt die Eingabe,
  // wird der Tresor sofort gelöscht und Tikho startet wie nie eingerichtet.
  async function duressHash(pass, salt) {
    const pw = await subtle.importKey('raw', enc.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
    return b64u.enc(new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, pw, 256)));
  }
  function sameStr(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return d === 0;
  }
  async function unlockPass(e) {
    e.preventDefault();
    const btn = $('h-unlock-btn');
    busy(btn, true, 'Unlocking …');
    const pass = $('h-unlock-pass').value;
    const du = v.meta.duress;
    const [kekR, dh] = await Promise.all([
      passKek(pass, b64u.dec(v.meta.salt)).catch(() => null),
      du ? duressHash(pass, b64u.dec(du.salt)).catch(() => '') : Promise.resolve(''),
    ]);
    if (du && dh && sameStr(dh, du.h)) {
      $('h-unlock-pass').value = '';
      if (!(await eraseAll())) { busy(btn, false, 'Unlock'); showEraseWait(); }
      return;
    }
    try {
      const kek = kekR;
      if (!kek) throw new Error('kek');
      v.vkRaw = await unseal(kek, v.meta.wrap, VAULT_AAD);
    } catch {
      await new Promise((r) => setTimeout(r, 800));
      busy(btn, false, 'Unlock');
      $('h-unlock-pass').select();
      shake($('h-unlock-form'));
      return toast('Wrong passphrase.');
    }
    $('h-unlock-pass').value = '';
    setHardLock(false);
    await finishUnlock();
  }

  async function unlockBio() {
    if (hardLocked()) return toast('Locked by you: enter your passphrase.');
    if (v.meta.nb) {
      const nb = v.meta.nb;
      try {
        const r = await nativeCall('get');
        const secret = Uint8Array.from(atob(r.secret), (c) => c.charCodeAt(0));
        const kek = await prfKek(secret, b64u.dec(nb.salt));
        wipe(secret);
        v.vkRaw = await unseal(kek, nb.wrap, VAULT_AAD);
      } catch (err) {
        const gone = err && /gone/.test(String(err.message || err));
        return toast(gone ? bioName() + ' changed on this device. Unlock with your passphrase and turn it on again.' : bioName() + ' did not unlock. Use your passphrase.');
      }
      return finishUnlock();
    }
    const pk = v.meta.pk;
    try {
      const secret = await prfGet(b64u.dec(pk.id), b64u.dec(pk.salt));
      const kek = await prfKek(secret, b64u.dec(pk.salt));
      wipe(secret);
      v.vkRaw = await unseal(kek, pk.wrap, VAULT_AAD);
    } catch {
      return toast(bioName() + ' did not unlock. Use your passphrase.');
    }
    await finishUnlock();
  }

  async function finishUnlock() {
    // Nur einmal: Face ID (automatisch) und Passphrase können fast gleichzeitig gelingen.
    if (finishUnlock.running) return;
    finishUnlock.running = true;
    v.vk = await aesKey(v.vkRaw);
    let bad = 0;
    // Profil: ein Lesefehler darf es nicht durch ein leeres ersetzen (Geräteliste, Push und
    // Geräte-ID gingen sonst beim nächsten Speichern verloren). Dann lieber neu laden lassen.
    let p;
    for (let i = 0; i < 3; i++) { try { p = await kvGet('p'); break; } catch { p = null; await new Promise((r) => setTimeout(r, 300)); } }
    if (p === null) {
      v.vk = null; if (v.vkRaw) wipe(v.vkRaw); v.vkRaw = null;
      finishUnlock.running = false;
      busy($('h-unlock-btn'), false, 'Unlock');
      return toast('Your saved data could not be read. Try again.');
    }
    if (p) {
      try { v.profile = JSON.parse(dec.decode(await unseal(v.vk, p, enc.encode('profile')))); }
      catch { v.profileLost = true; bad += 1; } // Ersatzprofil, aber das gespeicherte nie überschreiben (siehe saveProfile)
    }
    if (!v.profile || typeof v.profile.nick !== 'string') v.profile = { nick: 'Anonymous' };
    let keys = [];
    try { keys = await kvKeys(); } catch { bad += 1; }
    for (const k of keys) {
      if (typeof k !== 'string' || !k.startsWith('r:')) continue;
      try {
        const rec = JSON.parse(dec.decode(await unseal(v.vk, await kvGet(k), enc.encode('room:' + k.slice(2)))));
        if (rec && rec.lid === k.slice(2)) v.rooms.set(rec.lid, rec); else bad += 1;
      } catch { bad += 1; }
    }
    if (bad) toast(bad + ' saved item(s) could not be read and were skipped.');
    afterUnlock(false);
  }

  // Desktop (breites Fenster): Chatliste links, offener Chat rechts, wie bei WhatsApp Web.
  const deskMq = matchMedia('(min-width: 1024px)');
  const desk = () => deskMq.matches && document.body.classList.contains('in-vault');
  function layoutSplit() {
    if (!document.body.classList.contains('in-vault')) return;
    if (desk()) { $('home').hidden = false; $('frames').hidden = false; }
    else if (v.active) { $('home').hidden = true; $('frames').hidden = false; }
    else { $('frames').hidden = true; $('home').hidden = false; }
  }
  function afterUnlock(isNew) {
    document.body.classList.add('in-vault');
    // Dauerhaften Speicher erbitten, damit der Browser den Tresor nicht bei Platzmangel oder nach
    // langer Nichtnutzung wegräumt. Ob er zusagt, entscheidet der Browser; schadet nie.
    try { if (navigator.storage && navigator.storage.persist) navigator.storage.persisted().then((p) => p || navigator.storage.persist()).catch(() => {}); } catch {}
    if (!afterUnlock.mq) { afterUnlock.mq = true; deskMq.addEventListener('change', layoutSplit); }
    setTimeout(layoutSplit, 0);
    if (!v.profile.dev || typeof v.profile.dev.id !== 'string') { v.profile.dev = { id: hex(rand(12)), name: guessDevName() }; saveProfile(); }
    if (!Array.isArray(v.profile.devices)) v.profile.devices = [];
    // Abmeldungen gelöschter Chats nachholen (nach dem Start und alle 10 Minuten).
    setTimeout(offTodoStart, 3000);
    if (!afterUnlock.todo) { afterUnlock.todo = setInterval(() => { if (v.vk && v.profile) offTodoStart(); }, 600000); }
    if (!v.deskTimer) { v.deskTimer = setInterval(() => deskPoll().catch(() => {}), 60000); setTimeout(() => deskPoll().catch(() => {}), 3000); }
    if (!v.pruneTimer) { v.pruneTimer = setInterval(() => histPruneAll().catch(() => {}), 6 * 3600 * 1000); setTimeout(() => histPruneAll().catch(() => {}), 5000); }
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) v.hiddenAt = Date.now();
      else if (v.hiddenAt && Date.now() - v.hiddenAt > AUTOLOCK_MS) {
        // Während Anruf oder Verknüpfen nicht unterbrechen, aber sperren, sobald es vorbei ist.
        if (!v.link && ![...v.frames.values()].some((f) => f.inCall)) { lock(); return; }
        v.lockDue = true;
      }
      if (NATIVE) for (const f of v.frames.values()) if (!f.inCall) try { f.iframe.contentWindow.postMessage({ type: document.hidden ? 'sleep' : 'wake' }, location.origin); } catch {}
    });
    // Alte Vorschauen, deren Nachricht nach der Aufbewahrungsfrist schon weg ist, nicht mehr zeigen.
    for (const r of v.rooms.values()) {
      const days = [1, 7, 30].includes(r.keepDays) ? r.keepDays : null;
      if (r.pv && days && (Number(r.pv.ts) || r.last || 0) < Date.now() - days * 864e5) { delete r.pv; saveRoom(r); }
    }
    $('h-me').textContent = v.profile.nick;
    renderList();
    view('h-list');
    refreshPush();
    voipInit();
    ensureSelf().catch(() => {});
    // Gespeicherte Chats verbinden sich gleich, damit Nachrichten und Anrufe ankommen.
    sorted().filter((r) => !r.self).slice(0, MAX_LIVE).forEach((r) => ensureFrame(r.lid));
    if (v.linkIn) { const l = v.linkIn; v.linkIn = null; return startLinkIn(l); }
    if (v.invite) {
      const inv = v.invite;
      return rejoin(inv).then((done) => { if (done) v.invite = null; else askName('invite'); });
    }
    if (isNew && bioSupported()) { v.offerAt = Date.now(); view('h-offer-bio'); }
  }

  // ---------- Native App: Face ID über den iOS-Schlüsselbund ----------
  // Ein 32-Byte-Geheimnis liegt im Schlüsselbund, nur nach Face ID lesbar (im nativen Teil der iOS-App, der nicht zu diesem Code gehört).
  // Daraus wird wie beim Passkey ein Schlüssel abgeleitet, der den Tresorschlüssel verpackt (meta.nb).
  const NATIVE = location.protocol === 'capacitor:';
  if (!NATIVE) { const el = document.getElementById('h-bio-web'); if (el) el.hidden = false; }
  if (NATIVE) for (const a of document.querySelectorAll('a.terms-link')) a.href = 'https://app.tikho.app/terms.html';
  const nbio = { available: false, name: '' };
  const nativeCall = (method, opts) => window.Capacitor.nativePromise('CipherBio', method, opts || {});
  async function nativeBioInit() {
    if (!NATIVE || !window.Capacitor || !window.Capacitor.nativePromise) return;
    try { const s = await nativeCall('status'); nbio.available = !!s.available; nbio.name = String(s.name || ''); } catch {}
  }
  const hasBio = () => !!(v.meta && (v.meta.pk || v.meta.nb));

  // ---------- Passkey / Face ID (WebAuthn PRF) ----------
  function bioName() {
    if (NATIVE) return nbio.name || 'Face ID';
    return /iPhone|iPad|Macintosh/.test(navigator.userAgent) ? 'Face ID / Touch ID' : 'fingerprint or face';
  }
  function bioSupported() {
    // In der nativen App gibt es keine Web-Passkeys (Herkunft capacitor://); dort zählt der Schlüsselbund.
    if (NATIVE) return nbio.available;
    return !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create);
  }
  async function prfGet(id, salt) {
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: rand(32), // nur lokal: die Sicherheit kommt aus dem PRF-Geheimnis, nicht aus einer Server-Prüfung
        allowCredentials: [{ type: 'public-key', id }],
        userVerification: 'required',
        timeout: 60000,
        extensions: { prf: { eval: { first: salt } } },
      },
    });
    const r = cred && cred.getClientExtensionResults().prf;
    if (!r || !r.results || !r.results.first) throw new Error('no prf');
    return new Uint8Array(r.results.first);
  }
  async function enableNativeBio() {
    const btn = $('h-bio-enable');
    busy(btn, true);
    try {
      const r = await nativeCall('create');
      const secret = Uint8Array.from(atob(r.secret), (c) => c.charCodeAt(0));
      const salt = rand(32);
      const kek = await prfKek(secret, salt);
      wipe(secret);
      v.meta.nb = { salt: b64u.enc(salt), wrap: await seal(kek, v.vkRaw, VAULT_AAD) };
      delete v.meta.pk;
      await kvPut('meta', v.meta);
      toast(bioName() + ' is on. The passphrase still works as a fallback.');
      renderSettings();
      view('h-list');
    } catch {
      toast(bioName() + ' was not turned on. Your passphrase keeps working.');
    } finally {
      busy(btn, false);
    }
  }
  async function enableBio(fresh) {
    if (!v.vkRaw) return;
    // Direkt nach dem Einrichten (Angebot im Anschluss): die Passphrase wurde eben erst eingegeben.
    // Die Ausnahme gilt nur 2 Minuten und nur einmal (Doppeltipp startet nichts zweimal).
    const offer = fresh === true && v.view === 'h-offer-bio' && v.offerAt && Date.now() - v.offerAt < 120000;
    if (fresh === true) v.offerAt = 0; // Doppeltipp fängt der Knopf ab (enableBio.busy)
    if (!offer && !(await reauth('Turn on Face ID', 'Face ID becomes a second way to unlock. Enter your passphrase to turn it on.'))) return;
    if (NATIVE) return enableNativeBio();
    const btn = $('h-bio-enable');
    busy(btn, true);
    try {
      const salt = rand(32);
      const cred = await navigator.credentials.create({
        publicKey: {
          rp: { name: 'Tikho', id: location.hostname },
          user: { id: rand(16), name: 'Tikho', displayName: 'Tikho' },
          challenge: rand(32),
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' },
          timeout: 60000,
          extensions: { prf: { eval: { first: salt } } },
        },
      });
      const id = new Uint8Array(cred.rawId);
      const ext = cred.getClientExtensionResults().prf || {};
      let secret = ext.results && ext.results.first ? new Uint8Array(ext.results.first) : null;
      if (!secret) {
        if (ext.enabled === false) throw new Error('no prf');
        secret = await prfGet(id, salt); // manche Geräte liefern das Geheimnis erst beim ersten Anmelden
      }
      const kek = await prfKek(secret, salt);
      wipe(secret);
      v.meta.pk = { id: b64u.enc(id), salt: b64u.enc(salt), wrap: await seal(kek, v.vkRaw, VAULT_AAD) };
      await kvPut('meta', v.meta);
      toast(bioName() + ' is on. The passphrase still works as a fallback.');
      renderSettings();
      view('h-list');
    } catch {
      toast('This device or browser cannot unlock Tikho with ' + bioName() + '. Your passphrase keeps working.');
    } finally {
      busy(btn, false);
    }
  }
  async function disableBio() {
    const wasNative = !!v.meta.nb;
    delete v.meta.pk;
    delete v.meta.nb;
    await kvPut('meta', v.meta);
    if (wasNative) { try { await nativeCall('remove', { erase: false }); } catch {} } // nur der Face-ID-Schlüssel, Anrufe und Meldungen bleiben
    toast(wasNative ? bioName() + ' is off.' : bioName() + ' is off. The passkey can be removed in your device settings.');
    renderSettings();
  }

  // ---------- Speichern ----------
  // ---------- Profilfoto: klein, ohne Metadaten, nur verschlüsselt an Kontakte ----------
  const PIC_MAX = 24000; // Byte; wie ein Dateistück (28 KB) sicher unter der Server-Grenze von 64 KB
  const picUrls = new Map();
  function picUrl(pic) {
    if (!pic || typeof pic.d !== 'string' || typeof pic.h !== 'string') return null;
    let u = picUrls.get(pic.h);
    if (!u) {
      try { u = URL.createObjectURL(new Blob([b64u.dec(pic.d)], { type: 'image/jpeg' })); } catch { return null; }
      picUrls.set(pic.h, u);
    }
    return u;
  }
  function setAvatarPic(box, pic) {
    let img = box.querySelector('img.pic');
    const u = picUrl(pic);
    if (!u) { if (img) img.remove(); box.classList.remove('has-pic'); return; }
    if (!img) { img = document.createElement('img'); img.className = 'pic'; img.alt = ''; box.prepend(img); }
    if (img.src !== u) img.src = u;
    box.classList.add('has-pic');
  }
  async function makePic(file) {
    // Neu zeichnen entfernt Ort, Kamera und alle anderen Metadaten; mittig quadratisch zuschneiden.
    const bmp = await createImageBitmap(file);
    const side = Math.min(bmp.width, bmp.height);
    const c = document.createElement('canvas');
    c.width = c.height = 256;
    c.getContext('2d').drawImage(bmp, (bmp.width - side) / 2, (bmp.height - side) / 2, side, side, 0, 0, 256, 256);
    bmp.close && bmp.close();
    for (const q of [0.8, 0.68, 0.55, 0.42, 0.3]) {
      const blob = await new Promise((r) => c.toBlob(r, 'image/jpeg', q));
      if (!blob) break;
      const bytes = new Uint8Array(await blob.arrayBuffer());
      if (bytes.length <= PIC_MAX) {
        const h = hex(new Uint8Array(await subtle.digest('SHA-256', bytes))).slice(0, 16);
        return { d: b64u.enc(bytes), h };
      }
    }
    throw new Error('too big');
  }
  async function setMyPic(pic) {
    v.profile.photo = pic;
    await saveProfile();
    for (const f of v.frames.values()) { try { f.iframe.contentWindow.postMessage({ type: 'mypic', pic: pic || null }, location.origin); } catch {} }
    renderSettings();
  }
  function roomPic(r) {
    // Wie bei WhatsApp: im Zweierchat das Foto des Kontakts; in Gruppen die Initialen.
    if (r.self || !r.pics || (r.known || []).length !== 1) return null;
    const key = r.known[0][0];
    return r.pics[key] || null;
  }

  // Verlauf aus: in der Liste kein Nachrichtentext, nur die Art.
  const PV_KINDS = ['Disappearing message', 'Photo', 'Voice message', 'File', 'Message deleted', 'Message'];
  function previewText(rec, t) {
    t = String(t).slice(0, 90);
    return rec.keepDays === 0 && !PV_KINDS.includes(t) ? 'Message' : t;
  }
  async function saveProfile() {
    if (v.profileLost) return; // Profil war unlesbar: nichts überschreiben, die Chats bleiben trotzdem nutzbar
    await kvPut('p', await seal(v.vk, enc.encode(JSON.stringify(v.profile)), enc.encode('profile')));
  }
  function saveRoom(rec, now) {
    const t = v.saveTimers.get(rec.lid);
    if (t) clearTimeout(t.timer);
    const run = async () => {
      v.saveTimers.delete(rec.lid);
      if (!v.vk || !v.rooms.has(rec.lid)) return;
      const box = await seal(v.vk, enc.encode(JSON.stringify(rec)), enc.encode('room:' + rec.lid));
      if (!v.rooms.has(rec.lid)) return; // inzwischen gelöscht: nicht wiederbeleben
      await kvPut('r:' + rec.lid, box);
    };
    if (now) return run();
    v.saveTimers.set(rec.lid, { timer: setTimeout(run, 400), run });
  }
  // Ausstehende Speicherungen sofort schreiben (vor dem Sperren).
  async function flushSaves() {
    const pending = [...v.saveTimers.values()];
    for (const t of pending) clearTimeout(t.timer);
    await Promise.all(pending.map((t) => t.run().catch(() => {})));
    await Promise.all([...histCache.keys()].map((lid) => histWrite(lid).catch(() => {})));
  }

  async function newRoomRecord(name, password, invite) {
    const x = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const pk8 = new Uint8Array(await subtle.exportKey('pkcs8', x.privateKey));
    const xPub = new Uint8Array(await subtle.exportKey('raw', x.publicKey));
    const q = SXPQ.kem.keygen();
    const rec = {
      lid: hex(rand(12)),
      name: cleanName(name) || 'Chat ' + new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'short' }),
      secret: b64u.enc(invite ? invite.secret : rand(32)),
      password: password || '',
      cred: hex(rand(32)),
      nick: v.profile.nick,
      id: { x: b64u.enc(pk8), xPub: b64u.enc(xPub), qek: b64u.enc(q.publicKey), qdk: b64u.enc(q.secretKey) },
      verified: [], known: [],
      invited: !!invite, ticket: invite ? invite.ticket : null, joined: !invite, fresh: true,
      created: Date.now(), last: Date.now(),
    };
    wipe(pk8); wipe(q.secretKey);
    return rec;
  }

  // ---------- Chat-Liste ----------
  function initials(name) {
    const w = String(name || '').trim().split(/\s+/).filter(Boolean);
    const first = (x) => (x ? [...x][0] : '');
    return ((first(w[0]) + (w.length > 1 ? first(w[w.length - 1]) : '')) || '#').toUpperCase();
  }
  // Safe-Area (Dynamic Island, Home-Leiste) messen und an die Chat-Rahmen weitergeben.
  let probe = null;
  function insets() {
    if (!probe) {
      probe = document.createElement('div');
      probe.style.cssText = 'position:fixed;visibility:hidden;pointer-events:none;padding-top:var(--sat);padding-bottom:var(--sab)';
      document.body.append(probe);
    }
    const cs = getComputedStyle(probe);
    return { type: 'insets', top: parseFloat(cs.paddingTop) || 0, bottom: parseFloat(cs.paddingBottom) || 0 };
  }
  function sendInsets(win) {
    try { win.postMessage(insets(), location.origin); } catch {}
  }
  addEventListener('resize', () => { for (const f of v.frames.values()) if (f.iframe.contentWindow) sendInsets(f.iframe.contentWindow); });
  // Zeit wie in Nachrichten-Apps: heute die Uhrzeit, sonst «Yesterday», Wochentag oder Datum.
  function when(t) {
    if (!t) return '';
    const d = new Date(t), now = new Date();
    const day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const diff = Math.round((day(now) - day(d)) / 86400000);
    if (diff <= 0) return d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
    if (diff === 1) return 'Yesterday';
    if (diff < 7) return d.toLocaleDateString('en-GB', { weekday: 'long' });
    return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
  }
  function sorted() { return [...v.rooms.values()].sort((a, b) => b.last - a.last); }

  // «Notes to self»: ein Chat nur mit sich selbst, ohne Server-Verbindung. Liegt nur auf diesem Gerät.
  async function ensureSelf() {
    if ([...v.rooms.values()].some((r) => r.self) || v.profile.noSelf) return;
    const rec = await newRoomRecord('Notes to self', '', null);
    rec.self = true;
    rec.last = 0;
    v.rooms.set(rec.lid, rec);
    await saveRoom(rec, true);
    renderList();
  }

  // ---------- Verlauf (verschlüsselt im Tresor, nur auf diesem Gerät) ----------
  // Je Chat ein Eintrag «h:<lid>» mit den Nachrichten (Text, Metadaten, Reaktionen) und je Bild,
  // Datei oder Sprachnachricht ein Eintrag «hm:<lid>:<mid>». Alles mit dem Tresor-Schlüssel versiegelt.
  const HIST_MAX = 5000; // Nachrichten je Chat; ältere fallen weg
  const HIST_SHOW = 400; // so viele werden beim Öffnen gezeigt
  const histCache = new Map(); // lid -> { items, timer }
  const histAad = (lid) => enc.encode('hist:' + lid);
  const mediaAad = (lid, mid) => enc.encode('hist-media:' + lid + ':' + mid);
  // Anhang-Eintrag je Absender UND Nachrichten-ID: Neue Einträge (mv 2) hängen einen Hash des Absenders an
  // Schlüssel und AAD, damit eine fremde, gleiche ID den Anhang eines anderen weder überschreibt noch löscht.
  // Ältere Einträge (ohne mv) behalten ihren bisherigen Schlüssel.
  async function mediaRef(lid, it) {
    if (it.mv !== 2) return { key: 'hm:' + lid + ':' + it.mid, aad: mediaAad(lid, it.mid) };
    const tag = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('hm-owner|' + String(it.owner || ''))))).slice(0, 32);
    return { key: 'hm:' + lid + ':' + it.mid + ':' + tag, aad: enc.encode('hist-media2:' + lid + ':' + it.mid + ':' + tag) };
  }
  const mediaDel = (lid, it) => mediaRef(lid, it).then((r) => kvDel(r.key));
  // Aufbewahrungsfrist für alle Chats durchsetzen, nicht nur für geöffnete: nach dem Entsperren und alle 6 Stunden.
  async function histPruneAll() {
    for (const rec of [...v.rooms.values()]) {
      if (!v.vk || ![1, 7, 30].includes(rec.keepDays)) continue;
      const cached = histCache.has(rec.lid);
      try {
        const h = await histGet(rec.lid);
        if (!h.broken && histPrune(rec.lid, rec, h)) { h.dirty = true; await histWrite(rec.lid); if (rec.pvDirty) { delete rec.pvDirty; saveRoom(rec); } }
        if (!cached && !(v.frames && v.frames.has(rec.lid)) && !h.dirty) histCache.delete(rec.lid); // nicht im Speicher behalten
      } catch {}
      await new Promise((r) => setTimeout(r, 30)); // die Oberfläche nicht blockieren
    }
  }
  async function histGet(lid) {
    let h = histCache.get(lid);
    if (h) return h;
    let items = [], broken = false;
    try {
      const box = await kvGet('h:' + lid);
      if (box && v.vk) items = JSON.parse(dec.decode(await unseal(v.vk, box, histAad(lid))));
    } catch { items = []; broken = true; } // nicht lesbar: der gespeicherte Verlauf wird nicht überschrieben
    h = { items: Array.isArray(items) ? items : [], timer: null, broken };
    histCache.set(lid, h);
    return h;
  }
  function histSave(lid) {
    const h = histCache.get(lid);
    if (!h) return;
    h.dirty = true;
    if (!h.timer) h.timer = setTimeout(() => histWrite(lid).catch(() => {}), 800);
  }
  async function histWrite(lid) {
    const h = histCache.get(lid);
    if (!h) return;
    clearTimeout(h.timer);
    h.timer = null;
    if (h.broken) return false; // gespeicherter Verlauf unlesbar: nichts geschrieben
    // Pro Chat nacheinander schreiben; «gespeichert» erst nach bestätigter Transaktion.
    // Ergebnis: true = Stand gespeichert (oder nichts offen), false = nicht geschrieben.
    const run = async () => {
      if (!v.vk || !v.rooms.has(lid)) return false;
      if (!h.dirty) return true;
      h.dirty = false;
      try {
        const box = await seal(v.vk, enc.encode(JSON.stringify(h.items)), histAad(lid));
        const r = v.rooms.get(lid);
        if (r && r.keepDays !== 0 && !h.dropped && histCache.get(lid) === h) { await kvPut('h:' + lid, box); return true; }
        return r && r.keepDays === 0; // «Don't keep»: nichts zu speichern
      } catch (e) {
        h.dirty = true;
        if (!h.timer) h.timer = setTimeout(() => histWrite(lid).catch(() => {}), 5000);
        throw e;
      }
    };
    h.writing = (h.writing || Promise.resolve()).then(run, run);
    return h.writing;
  }
  // Aufbewahrung des Chats anwenden: null = für immer, sonst Tage.
  function histPrune(lid, rec, h) {
    const days = rec && [1, 7, 30].includes(rec.keepDays) ? rec.keepDays : null;
    const cut = days ? Date.now() - days * 864e5 : 0;
    const tombCut = Date.now() - 32 * 864e5; // so lange kann das Postfach ein Original noch liefern (30 Tage + Puffer)
    let changed = false;
    // Gelöschte Nachricht nach Ablauf der Frist: nur ein minimaler Vermerk (Absender und ID, kein Inhalt) bleibt,
    // solange das Postfach das Original noch zustellen könnte.
    for (const it of h.items) {
      if (it.del && !it.tomb && it.ts < cut && it.ts >= tombCut) {
        if (it.media) mediaDel(lid, it).catch(() => {});
        Object.assign(it, { tomb: true, text: '', media: null, re: null, reacts: null, nick: '', tag: '', via: '', kind: '' });
        changed = true;
      }
    }
    let drop = h.items.filter((it) => (it.tomb ? it.ts < tombCut : it.ts < cut));
    const live = h.items.filter((it) => !it.tomb).length;
    if (live - drop.filter((it) => !it.tomb).length > HIST_MAX) drop = drop.concat(h.items.filter((it) => !it.tomb).slice(0, live - HIST_MAX));
    if (!drop.length) return changed;
    const gone = new Set(drop);
    h.items = h.items.filter((it) => !gone.has(it));
    for (const it of drop) if (it.media) mediaDel(lid, it).catch(() => {});
    // Vorschau nicht länger zeigen als die Nachricht selbst aufbewahrt wird.
    if (rec && rec.pv && days && !(Number(rec.pv.ts) >= cut)) {
      const last = h.items.filter((it) => !it.tomb).pop();
      if (last) rec.pv = { t: previewText(rec, last.del ? 'Message deleted' : last.text || (last.kind === 'image' ? 'Photo' : last.kind === 'audio' ? 'Voice message' : 'File')), mine: !!last.mine, eph: false, ts: last.ts };
      else delete rec.pv;
      rec.pvDirty = true;
    }
    return true;
  }
  async function histLoad(lid) {
    const rec = v.rooms.get(lid);
    if (!rec || rec.keepDays === 0 || !v.vk) return null;
    const h = await histGet(lid);
    if (histPrune(lid, rec, h)) { histSave(lid); if (rec.pvDirty) { delete rec.pvDirty; saveRoom(rec); } }
    // Anhänge, deren Löschung früher fehlschlug: jetzt erneut versuchen.
    for (const it of h.items) if (it.mpend) mediaDel(lid, it).then(() => { delete it.mpend; histSave(lid); }, () => {});
    const items = h.items.filter((it) => !it.tomb).slice(-HIST_SHOW);
    const media = {};
    for (const it of items) {
      if (!it.media || it.del) continue;
      try {
        const r = await mediaRef(lid, it);
        const box = await kvGet(r.key);
        if (box) media[it.owner + '|' + it.mid] = await unseal(v.vk, box, r.aad);
      } catch {}
    }
    // Alle Löschungen (auch von schon empfangenen Nachrichten), damit eine erneute Zustellung nichts zurückbringt.
    return { items, media, tombs: h.items.filter((it) => it.tomb || it.del).map((it) => it.owner + '|' + it.mid) };
  }
  const H_MID = /^[0-9a-f]{32}$/;
  async function histUpdate(lid, rec, m) {
    if (rec.keepDays === 0 || !v.vk) return;
    const h = await histGet(lid);
    if (m.type === 'hist-add') {
      const it = m.item;
      // Doppelt nur bei gleicher ID UND gleichem Absender: eine fremde, gleiche ID verdrängt keine echte Nachricht.
      if (!it || typeof it !== 'object' || !H_MID.test(it.mid || '') || h.items.some((x) => x.mid === it.mid && x.owner === String(it.owner || '').slice(0, 4000))) return;
      const md = it.media && typeof it.media === 'object' ? { name: String(it.media.name || '').slice(0, 200), size: Number(it.media.size) || 0, w: Number(it.media.w) || 0, h: Number(it.media.h) || 0, dur: Number(it.media.dur) || 0 } : null;
      h.items.push({ mid: it.mid, mine: it.mine === true, nick: String(it.nick || '').slice(0, 60), tag: String(it.tag || '').slice(0, 40), owner: String(it.owner || '').slice(0, 4000), via: String(it.via || '').slice(0, 60), text: String(it.text || '').slice(0, 8000), re: it.re && typeof it.re === 'object' ? { id: String(it.re.id || ''), o: IDK.test(String(it.re.o || '')) ? it.re.o : undefined, nick: String(it.re.nick || '').slice(0, 40), text: String(it.re.text || '').slice(0, 120) } : null, ts: Number(it.ts) || Date.now(), kind: ['image', 'audio', 'file'].includes(it.kind) ? it.kind : '', media: md, mv: 2 });
      h.items.sort((a, b) => a.ts - b.ts);
      histPrune(lid, rec, h);
    } else {
      const it = h.items.find((x) => x.mid === m.mid && (typeof m.owner !== 'string' || x.owner === m.owner));
      if (!it) {
        // Löschung vor dem Original (z. B. Original im Postfach noch nicht lesbar): Grabstein, damit es später nicht auftaucht.
        if (m.type === 'hist-del' && typeof m.owner === 'string' && H_MID.test(m.mid || '')) {
          // Höchstens 300 solche Vorab-Vermerke je Absender; ein Mitglied kann den Tresor damit nicht aufblähen.
          const own = h.items.filter((x) => x.pre && x.owner === m.owner);
          if (own.length >= 300) { const old = new Set(own.slice(0, own.length - 299)); h.items = h.items.filter((x) => !old.has(x)); }
          h.items.push({ mid: m.mid, owner: m.owner.slice(0, 4000), tomb: true, del: true, pre: true, text: '', ts: Date.now(), mine: m.owner === 'me', nick: '', tag: '', via: '', re: null, kind: '', media: null });
          histSave(lid);
        }
        return;
      }
      if (m.type === 'hist-media') {
        if (!(m.bytes instanceof Uint8Array) || m.bytes.length > 50 * 1024 * 1024) return;
        const r = await mediaRef(lid, it);
        const box = await seal(v.vk, m.bytes, r.aad);
        if (rec.keepDays === 0 || h.dropped || histCache.get(lid) !== h) return; // inzwischen «Don't keep» oder gelöscht
        if (it.del || !it.media || !h.items.includes(it)) return; // Nachricht inzwischen gelöscht
        await kvPut(r.key, box);
        return;
      }
      if (m.type === 'hist-react') {
        it.reacts = it.reacts || {};
        if (typeof m.who === 'string' && m.who.length < 4000) { if (m.e) it.reacts[m.who] = String(m.e).slice(0, 8); else delete it.reacts[m.who]; }
      } else if (m.type === 'hist-del') {
        if (typeof m.owner === 'string' && it.owner !== m.owner) return;
        let mediaOk = true;
        if (it.media || it.mpend) {
          // Anhang mit der Löschung zusammen entfernen; klappt das nicht, vormerken und nicht als erledigt melden.
          try { await mediaDel(lid, it); delete it.mpend; } catch { mediaOk = false; }
        }
        if (m.gone && mediaOk) h.items = h.items.filter((x) => x !== it);
        else { it.del = true; it.text = ''; it.media = null; it.re = null; it.reacts = null; if (!mediaOk) it.mpend = true; }
        histSave(lid);
        return mediaOk;
      }
    }
    histSave(lid);
  }
  async function histDrop(lid) {
    const h = histCache.get(lid);
    if (h) h.dropped = true; // ein noch laufender Schreibvorgang schreibt danach nichts mehr
    if (h && h.timer) clearTimeout(h.timer);
    histCache.delete(lid);
    try { for (const k of await kvKeys()) if (typeof k === 'string' && (k === 'h:' + lid || k.startsWith('hm:' + lid + ':'))) await kvDel(k); } catch {}
  }

  // Eigener Code, den niemand gescannt hat: nach Ablauf (10 min) still entfernen.
  const PEND_MS = 11 * 60 * 1000;
  const waiting = (r) => !!r.codeAt && !(r.known || []).length;
  function prunePending() {
    for (const r of [...v.rooms.values()]) {
      if (!waiting(r) || Date.now() - r.codeAt < PEND_MS || v.active === r.lid) continue;
      dropFrame(r.lid);
      v.rooms.delete(r.lid);
      const t = v.saveTimers.get(r.lid);
      if (t) clearTimeout(t.timer);
      v.saveTimers.delete(r.lid);
      kvDel('r:' + r.lid).catch(() => {});
      histDrop(r.lid);
    }
  }
  setInterval(() => { if (v.rooms && v.rooms.size) prunePending(); }, 60000);
  function renderList() {
    const list = $('h-rooms');
    list.replaceChildren();
    prunePending();
    const all = sorted().filter((r) => !waiting(r));
    $('h-empty').hidden = all.some((r) => !r.self); // «Notes to self» allein zählt nicht als Chat
    $('h-tools').hidden = all.length === 0;
    const q = ($('h-search').value || '').trim().toLowerCase();
    const rooms = all.filter((r) => {
      const f = v.frames.get(r.lid);
      if (q && !r.name.toLowerCase().includes(q)) return false;
      if (v.filter === 'unread') return !!(f && f.unread);
      if (v.filter === 'groups') return (r.known || []).length > 1;
      return true;
    });
    $('h-nomatch').hidden = !all.length || rooms.length > 0;
    let unread = 0;
    for (const r of rooms) {
      const f = v.frames.get(r.lid);
      const li = el('li', 'room-item' + (f && f.unread ? ' unread' : '') + (r.lid === v.active ? ' active' : ''));
      const open = el('button', 'room-open');
      open.type = 'button';
      const dot = el('span', 'avatar');
      let hue = 0;
      for (const ch of r.name) hue = (hue * 31 + ch.codePointAt(0)) % 360;
      dot.style.setProperty('--hue', String(hue));
      dot.append(el('span', 'avatar-text', initials(r.name)), el('span', 'dot' + (f && f.online ? ' on' : '')));
      setAvatarPic(dot, roomPic(r));
      dot.title = f && f.online ? 'connected' : 'not connected';
      const name = el('span', 'room-name', r.name);
      if (!r.self && r.verified && r.verified.length) {
        const sh = el('span', 'room-shield');
        sh.title = 'Verified';
        sh.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5 2.5 3.6v4c0 3.2 2.3 5.6 5.5 6.9 3.2-1.3 5.5-3.7 5.5-6.9v-4z"/><path class="ck" d="m5.4 8.1 1.8 1.8 3.4-3.6"/></svg>';
        name.append(sh);
      }
      const pvText = r.pv && !r.refused && !r.kicked ? (r.pv.mine ? 'You: ' : '') + previewText(r, r.pv.t) : '';
      const sub = el('span', 'room-sub' + (pvText ? ' pv' + (r.pv.eph ? ' eph' : '') : ''), pvText || (r.self ? 'Only you, on this device' : r.refused ? (r.joined ? 'Access lost: scan a new code from a participant' : 'Invitation invalid or expired')
        : r.kicked ? 'You were removed from this group'
        : (r.ublock || []).length && r.known.length === 1 ? 'Blocked'
        : r.known.length > 1 ? r.known.length + ' people' + (r.verified.length ? ', ' + r.verified.length + ' verified' : '')
        : r.verified.length ? 'Verified' : r.known.length ? 'Not verified yet' : 'Waiting for someone to join'));
      const text = el('span', 'room-text');
      text.append(name, sub);
      const meta = el('span', 'room-meta');
      meta.append(el('span', 'room-time', when(r.last)));
      if (f && f.unread) { meta.append(el('span', 'badge', String(f.unread))); }
      open.append(dot, text, meta);
      open.addEventListener('click', (e) => {
        if (open.dataset.swiped) { e.preventDefault(); delete open.dataset.swiped; return; }
        if (li.classList.contains('swiped')) { closeSwipe(); return; }
        openRoom(r.lid);
      });
      const more = el('button', 'btn icon-btn more', '⋯');
      more.type = 'button';
      more.setAttribute('aria-label', 'Rename or delete ' + r.name);
      more.addEventListener('click', () => askEdit(r.lid));
      // Hinter der Zeile: Aktionen, die beim Wischen nach links erscheinen (wie in iOS-Mail)
      const acts = el('div', 'room-actions');
      const ren = el('button', 'swipe-btn rename', 'Rename');
      ren.type = 'button';
      ren.tabIndex = -1;
      ren.addEventListener('click', () => { closeSwipe(); askEdit(r.lid); });
      const del = el('button', 'swipe-btn delete', 'Delete');
      del.type = 'button';
      del.tabIndex = -1;
      del.addEventListener('click', () => { closeSwipe(); askEdit(r.lid); $('h-del-btn').hidden = true; $('h-del-confirm').hidden = false; });
      acts.append(ren, del);
      swipeable(li, open);
      li.append(acts, open, more);
      list.append(li);
    }
    for (const r of all) { const f = v.frames.get(r.lid); if (f && f.unread) unread += f.unread; }
    if (navigator.setAppBadge) (unread ? navigator.setAppBadge(unread) : navigator.clearAppBadge()).catch(() => {});
  }

  // Wischen nach links öffnet die Aktionen einer Zeile; nur eine Zeile ist offen.
  const SWIPE_W = 168;
  function closeSwipe() {
    for (const li of document.querySelectorAll('.room-item.swiped')) {
      li.classList.remove('swiped');
      li.querySelector('.room-open').style.transform = '';
    }
  }
  document.addEventListener('pointerdown', (e) => { if (!e.target.closest('.room-item.swiped')) closeSwipe(); }, true);
  function swipeable(li, row) {
    let x0 = 0, y0 = 0, dx = 0, drag = false, id = null, base = 0;
    row.addEventListener('pointerdown', (e) => {
      if (e.pointerType === 'mouse') return;
      id = e.pointerId; x0 = e.clientX; y0 = e.clientY; dx = 0; drag = false;
      base = li.classList.contains('swiped') ? -SWIPE_W : 0;
    });
    row.addEventListener('pointermove', (e) => {
      if (e.pointerId !== id) return;
      const mx = e.clientX - x0, my = e.clientY - y0;
      if (!drag) {
        if (Math.abs(my) > 10) { id = null; return; }
        if (Math.abs(mx) < 10) return;
        drag = true;
        if (!li.classList.contains('swiped')) closeSwipe();
        li.classList.add('dragging');
        try { row.setPointerCapture(id); } catch {}
      }
      dx = Math.max(-SWIPE_W - 40, Math.min(0, base + mx));
      row.style.transform = 'translateX(' + dx + 'px)';
    });
    const end = (e) => {
      if (e.pointerId !== id) return;
      id = null;
      li.classList.remove('dragging');
      if (!drag) return;
      row.dataset.swiped = '1';
      setTimeout(() => { delete row.dataset.swiped; }, 350);
      const open = dx < -SWIPE_W / 2.5;
      li.classList.toggle('swiped', open);
      row.style.transform = open ? 'translateX(' + -SWIPE_W + 'px)' : '';
    };
    row.addEventListener('pointerup', end);
    row.addEventListener('pointercancel', end);
  }

  function ensureFrame(lid) {
    if (v.frames.has(lid)) return v.frames.get(lid);
    if (v.frames.size >= MAX_LIVE) {
      // Den am längsten unbenutzten, nicht sichtbaren Chat trennen.
      const old = sorted().reverse().find((r) => v.frames.has(r.lid) && r.lid !== v.active);
      if (old) dropFrame(old.lid);
    }
    const iframe = document.createElement('iframe');
    iframe.className = 'room-frame';
    iframe.hidden = true;
    iframe.setAttribute('allow', 'camera; microphone; fullscreen');
    iframe.setAttribute('referrerpolicy', 'no-referrer');
    iframe.title = 'Chat';
    iframe.src = '/app/?room';
    const f = { iframe, online: false, unread: 0 };
    v.frames.set(lid, f);
    $('frames').append(iframe);
    return f;
  }
  function dropFrame(lid) {
    const f = v.frames.get(lid);
    if (!f) return;
    try { f.iframe.contentWindow.postMessage({ type: 'lock' }, location.origin); } catch {}
    f.iframe.remove();
    v.frames.delete(lid);
    if (v.active === lid) showList();
  }

  function openRoom(lid) {
    const rec = v.rooms.get(lid);
    if (!rec) return;
    const f = ensureFrame(lid);
    awayFrames(lid);
    for (const [id, g] of v.frames) g.iframe.hidden = id !== lid;
    v.active = lid;
    f.unread = 0;
    rec.last = Date.now();
    saveRoom(rec);
    if (desk()) { if (v.view !== 'h-list') view('h-list'); renderList(); } else $('home').hidden = true;
    $('frames').hidden = false;
    hideRingBanner(lid);
    try { f.iframe.focus(); } catch {}
  }
  // Chats, die aus dem Blick gehen, beenden eine laufende Aufnahme (ein verstecktes iframe bekommt kein pagehide).
  function awayFrames(except) {
    for (const [id, g] of v.frames) if (id !== except) try { g.iframe.contentWindow.postMessage({ type: 'away' }, location.origin); } catch {}
  }
  function showList() {
    awayFrames(null);
    v.active = null;
    v.fromChat = true;
    for (const g of v.frames.values()) g.iframe.hidden = true;
    $('frames').hidden = !desk();
    $('home').hidden = false;
    renderList();
    view('h-list');
  }

  function frameOf(src) {
    for (const [lid, f] of v.frames) if (f.iframe.contentWindow === src) return lid;
    return null;
  }

  function onFrame(e) {
    if (e.origin !== location.origin || !e.data || typeof e.data !== 'object') return;
    if (v.link && e.source === v.link.iframe.contentWindow) { onLinkFrame(e.data, e.source); return; }
    const lid = frameOf(e.source);
    if (!lid) return;
    const rec = v.rooms.get(lid);
    const f = v.frames.get(lid);
    const m = e.data;
    if (!rec) { const t = offTodoOf(lid); if (t) onTodoFrame(t, lid, f, e.source, m); return; }
    switch (m.type) {
      case 'mbox-off-done':
        if (f && f.offDone) f.offDone(true);
        break;
      case 'ready': {
        const spec = { ...rec, myPic: rec.self ? null : v.profile.photo || null, vault: { bio: hasBio() }, dev: v.profile.dev, push: v.profile.push || null, voip: voipSpec() };
        sendInsets(e.source);
        e.source.postMessage({ type: 'open', spec }, location.origin);
        f.opened = true;
        if (v.prefill && v.prefill.lid === lid) { const t = v.prefill.text; v.prefill = null; setTimeout(() => { try { e.source.postMessage({ type: 'prefill', text: t }, location.origin); } catch {} }, 600); }
        if (rec.fresh) { rec.fresh = false; saveRoom(rec); }
        break;
      }
      case 'joined':
        if (!rec.joined || rec.ticket || rec.refused) { rec.joined = true; rec.ticket = null; rec.refused = false; saveRoom(rec); renderList(); }
        if (v.joinWait.has(lid)) { v.joinWait.get(lid)(true); v.joinWait.delete(lid); }
        break;
      case 'refused':
        if (!rec.refused) { rec.refused = true; saveRoom(rec); renderList(); }
        if (v.joinWait.has(lid)) { v.joinWait.get(lid)(false); v.joinWait.delete(lid); }
        // Per QR-Code oder Link beigetreten und nie drin gewesen: vielleicht fehlt das Raumkennwort.
        else if (rec.auto && !rec.joined && rec.ticket && !rec.pwAsked && v.active === lid) {
          rec.pwAsked = true;
          saveRoom(rec);
          const pw = typeof prompt === 'function' ? prompt('Could not join. If this chat has a room password, enter it here. Otherwise the invitation has expired: ask for a new QR code.') : null;
          if (pw) {
            // Mit Kennwort neu versuchen; ist es falsch, wird beim nächsten Abweisen wieder gefragt.
            rec.password = pw.slice(0, 256); rec.refused = false; rec.pwAsked = false;
            Promise.resolve(saveRoom(rec, true)).then(() => { dropFrame(lid); openRoom(lid); }, () => toast('Could not save the password. Try again.'));
          }
        }
        break;
      case 'owndev': {
        const id = devId(m.dev && m.dev.dev);
        if (id && id !== v.profile.dev.id && !v.profile.devices.some((d) => d.id === id) && v.profile.devices.length < 16) {
          v.profile.devices.push({ id, name: cleanName((m.dev && m.dev.name) || '') || 'Other device', added: Date.now() });
          saveProfile();
        }
        break;
      }
      case 'ticket': {
        const w = v.tickets.get(m.nonce);
        if (w) { v.tickets.delete(m.nonce); w(m); }
        break;
      }
      case 'call':
        f.inCall = !!m.on;
        if (m.on && v.ringBack === lid) v.ringBack = null;
        if (!m.on) lockIfDue();
        break;
      case 'status':
        f.online = !!m.ok;
        if (!v.active) renderList();
        break;
      case 'save': {
        const verified = Array.isArray(m.verified) ? m.verified.filter((x) => typeof x === 'string').slice(0, 64) : [];
        const known = Array.isArray(m.known) ? m.known.filter((p) => Array.isArray(p) && typeof p[0] === 'string' && typeof p[1] === 'string').slice(0, 64).map((p) => [p[0], cleanName(p[1])]) : [];
        const ids = (a) => (Array.isArray(a) ? a.filter((x) => typeof x === 'string').slice(0, 64) : []);
        rec.verified = verified;
        if (Array.isArray(m.ublock)) rec.ublock = m.ublock.filter((x) => typeof x === 'string' && IDK.test(x)).slice(0, 64);
        if (Array.isArray(m.admins)) rec.admins = m.admins.filter((x) => typeof x === 'string' && IDK.test(x)).slice(0, 32);
        // Laufende Abstimmung über die Admin-Liste (nur Identitäten und Listen davon, sonst nichts).
        if (m.admVote === null) delete rec.admVote;
        else if (m.admVote !== undefined) { const av = cleanAdmVote(m.admVote); if (av) rec.admVote = av; else delete rec.admVote; }
        if (Array.isArray(m.admPend)) { const ap = cleanAdmPend(m.admPend); if (ap.length) rec.admPend = ap; else delete rec.admPend; }
        rec.held = ids(m.held);
        rec.blocked = ids(m.blocked);
        rec.known = known;
        if (rec.auto && known.length) {
          rec.auto = false;
          if (rec.codeAt) { delete rec.codeAt; if (v.active !== lid) toast((cleanName(known[0][1]) || 'Someone') + ' joined. The chat is in your list.'); }
          rec.name = (rec.desk ? 'Support · ' : '') + (cleanName(known[0][1]) || 'Someone');
          e.source.postMessage({ type: 'name', name: rec.name }, location.origin);
          renderList();
        }
        Object.assign(rec, cleanDevState(m));
        const off = cleanOff(m.off);
        if (off) rec.off = off;
        saveRoom(rec);
        break;
      }
      case 'move': {
        // Die Gruppe zieht in einen neuen Raum um (ein Admin hat jemanden entfernt): neues Raumgeheimnis
        // und eigener Zugangsschlüssel, Ende-zu-Ende vom Admin. Kennung, Verlauf und Kontakte bleiben.
        if (typeof m.s !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(m.s) || !H64.test(m.c || '') || m.s === rec.secret) break;
        const idl = (a, n) => (Array.isArray(a) ? a.filter((x) => typeof x === 'string' && IDK.test(x)).slice(0, n) : []);
        const rm = idl(m.rm, 16);
        const gone = (rec.known || []).filter(([k]) => rm.includes(k)).map(([, n]) => n);
        rec.secret = m.s; rec.cred = m.c; rec.password = ''; rec.ticket = null; rec.joined = true; rec.refused = false; rec.invited = true;
        rec.admins = idl(m.adm, 32);
        delete rec.admVote; delete rec.admPend; // neuer Raum: die Admin-Liste kommt vom Admin, der umzieht
        rec.blocked = [...new Set([...(rec.blocked || []), ...rm])].slice(-64);
        rec.known = (rec.known || []).filter(([k]) => !rm.includes(k));
        rec.verified = (rec.verified || []).filter((k) => !rm.includes(k));
        if (rec.off && Array.isArray(rec.off.peers)) rec.off.peers = rec.off.peers.filter((x) => !rm.includes(x[0]));
        if (rec.pics) for (const k of rm) delete rec.pics[k];
        rec.moveNote = { by: cleanName(m.by || '') || 'An admin', who: cleanName(m.who || '') || gone[0] || 'someone' };
        saveRoom(rec);
        const wasActive = v.active === lid;
        dropFrame(lid);
        if (wasActive) openRoom(lid); else ensureFrame(lid);
        renderList();
        break;
      }
      case 'report':
        // Meldung: Support-Chat öffnen, Text ins Eingabefeld (abgeschickt wird erst von der Nutzerin)
        if (typeof m.text === 'string' && !rec.support) reportToSupport(m.text.slice(0, 2000)).catch(() => toast('Could not open the support chat.'));
        break;
      case 'move-seen':
        if (rec.moveNote) { delete rec.moveNote; saveRoom(rec); }
        break;
      case 'kicked':
        if (!rec.kicked) { rec.kicked = true; saveRoom(rec); renderList(); }
        break;
      case 'preview': {
        const pv = m.p && typeof m.p === 'object' ? m.p : null;
        if (!pv || typeof pv.t !== 'string') break;
        if (!pv.t) { delete rec.pv; saveRoom(rec); renderList(); break; }
        // Verspätete Nachricht älter als die lokale Aufbewahrung: keine Textvorschau speichern.
        if ([1, 7, 30].includes(rec.keepDays) && Number(pv.ts) > 0 && Number(pv.ts) < Date.now() - rec.keepDays * 864e5) {
          if (pv.reset) delete rec.pv; // Ersatz für eine gelöschte Nachricht ist selbst abgelaufen: keine Vorschau mehr
          saveRoom(rec); renderList(); break;
        }
        rec.pv = { t: previewText(rec, pv.t), mine: !!pv.mine, eph: !!pv.eph, ts: pv.reset ? Number(pv.ts) || 0 : Number(pv.ts) || Date.now() };
        if (!pv.reset) rec.last = Math.max(rec.last || 0, Number(pv.ts) || Date.now());
        saveRoom(rec);
        clearTimeout(v.listTimer);
        v.listTimer = setTimeout(renderList, 120);
        break;
      }
      case 'pic': {
        // Foto eines Kontakts (vom Chat geprüft: JPEG, Grösse, Prüfsumme selbst berechnet)
        if (typeof m.key !== 'string' || m.key.length > 200) break;
        rec.pics = rec.pics || {};
        const ok = m.pic && typeof m.pic.d === 'string' && m.pic.d.length <= 64000 && /^[A-Za-z0-9_-]+$/.test(m.pic.d) && /^[0-9a-f]{16}$/.test(m.pic.h);
        if (ok) rec.pics[m.key] = { d: m.pic.d, h: m.pic.h };
        else delete rec.pics[m.key];
        saveRoom(rec);
        renderList();
        break;
      }
      case 'unread':
        rec.last = Date.now();
        saveRoom(rec);
        if (v.active !== lid || document.hidden) { f.unread += 1; renderList(); }
        break;
      case 'ring':
        onRing(lid, String(m.text || 'Incoming call'), e.source, typeof m.w === 'string' && /^[0-9a-f]{32}$/.test(m.w) ? m.w : null);
        break;
      case 'ringstop':
        hideRingBanner(lid);
        ringOff(lid);
        if (v.ringBack === lid && !m.accepting) { v.ringBack = null; setTimeout(() => { if (v.active === lid && !f.inCall) showList(); }, 300); }
        break;
      case 'back':
        showList();
        break;
      case 'vx-done':
        if (v.voip && v.voip.x && m.t === v.voip.x && v.profile && !v.profileLost) {
          v.profile.vxDone = m.t;
          v.voip = { ...v.voip, x: null };
          saveProfile().catch(() => {});
          tellFramesVoip();
        }
        break;
      case 'hist-get':
        histLoad(lid).then((h) => { try { e.source.postMessage({ type: 'hist', hist: h }, location.origin); } catch {} }, () => { try { e.source.postMessage({ type: 'hist', hist: null }, location.origin); } catch {} });
        break;
      case 'hist-del':
        if (typeof m.confirm === 'string' && m.confirm.length <= 40) {
          // Aus dem Postfach: der Chat quittiert dem Server erst, wenn die Löschung gespeichert ist.
          const src = e.source, c = m.confirm;
          histUpdate(lid, rec, m).then((ok) => (ok === false ? false : histWrite(lid))).then((ok) => {
            if (ok === false) { const h = histCache.get(lid); if (h && h.broken) histCache.delete(lid); } // beim nächsten Versuch neu lesen
            try { src.postMessage({ type: ok === false ? 'hist-unsaved' : 'hist-saved', confirm: c }, location.origin); } catch {}
          }, () => { try { src.postMessage({ type: 'hist-unsaved', confirm: c }, location.origin); } catch {} });
          break;
        }
        histUpdate(lid, rec, m).catch(() => {});
        break;
      case 'hist-add':
      case 'hist-react':
      case 'hist-media':
        histUpdate(lid, rec, m).catch(() => {});
        break;
      case 'prefs-ttl':
        if ([0, 30, 300, 3600].includes(m.ttl)) { rec.ttl = m.ttl; saveRoom(rec); }
        break;
      case 'qr-closed':
        // «Mein Code» ohne Kontakt: zurück zur Liste. Der Chat bleibt unsichtbar, bis jemand beitritt.
        if (rec.codeAt && !(rec.known || []).length && v.active === lid) showList();
        break;
      case 'panic':
        panic();
        break;
      default:
    }
  }

  // Klingelton bei eingehenden Anrufen. In der iOS-App nativ (Lautlos-Schalter, Vibration),
  // im Browser als kurzer Zweiklang über Web Audio, solange die Seite offen ist.
  let ringing = null;
  let ringCtx = null;
  function chime() {
    try {
      ringCtx = ringCtx || new AudioContext();
      if (ringCtx.state === 'suspended') ringCtx.resume().catch(() => {});
      const t0 = ringCtx.currentTime + 0.02;
      for (const [at, f] of [[0, 659.25], [0.18, 987.77], [0.6, 659.25], [0.78, 987.77]]) {
        const o = ringCtx.createOscillator(); const g = ringCtx.createGain();
        o.frequency.value = f; o.type = 'sine';
        g.gain.setValueAtTime(0, t0 + at);
        g.gain.linearRampToValueAtTime(0.25, t0 + at + 0.01);
        g.gain.exponentialRampToValueAtTime(0.001, t0 + at + 1.1);
        o.connect(g).connect(ringCtx.destination);
        o.start(t0 + at); o.stop(t0 + at + 1.2);
      }
    } catch {}
  }
  function ringOn(lid) {
    if (ringing) return;
    ringing = { lid, timer: null, end: setTimeout(() => ringOff(lid), 60000) };
    if (NATIVE) { window.Capacitor.nativePromise('CipherRing', 'start', {}).catch(() => {}); return; }
    chime();
    ringing.timer = setInterval(chime, 3000);
  }
  function ringOff(lid) {
    if (!ringing || (lid && ringing.lid !== lid)) return;
    clearInterval(ringing.timer); clearTimeout(ringing.end);
    ringing = null;
    if (NATIVE) window.Capacitor.nativePromise('CipherRing', 'stop', {}).catch(() => {});
  }
  // Eingehender Anruf im Chat. In der iOS-App zuerst fragen, ob er schon in der
  // iOS-Anrufanzeige (CallKit, per VoIP-Push geweckt) angenommen wurde: dann direkt verbinden.
  async function onRing(lid, text, src, w) {
    let answered = false;
    // Die Anrufanzeige gilt nur für den Anruf mit derselben Kennung w (aus dem Weck-Push).
    if (NATIVE) { try { answered = !!(await window.Capacitor.nativePromise('CipherVoip', 'claim', w ? { w } : {})).answered; } catch {} }
    if (answered) {
      // In der iOS-Anrufanzeige angenommen: Der Nutzer hat diesen Anruf gewählt. Ein Gespräch in einem anderen
      // Chat beenden, sonst liefe es verdeckt mit Mikrofon und Kamera weiter.
      for (const [l, f] of v.frames) if (l !== lid && f.inCall) try { f.iframe.contentWindow.postMessage({ type: 'hangup' }, location.origin); } catch {}
      try { src.postMessage({ type: 'answer' }, location.origin); } catch {}
      if (v.active !== lid) openRoom(lid);
      return;
    }
    // Läuft schon ein Gespräch in einem anderen Chat: nicht wegspringen (der laufende Anruf mit Kamera und
    // Mikrofon liefe sonst verdeckt weiter), sondern dem Anrufer «besetzt» melden und nur kurz hinweisen.
    if ([...v.frames.entries()].some(([l, f]) => l !== lid && f.inCall)) {
      try { src.postMessage({ type: 'busy' }, location.origin); } catch {}
      const r = v.rooms.get(lid);
      toast((r && r.name ? r.name : 'Someone') + ' is calling. You are already in a call.');
      return;
    }
    // Vollbild statt Banner: den Chat öffnen, dort klingelt es mit Annehmen/Ablehnen.
    // Nach Ablehnen oder Auflegen des Anrufers geht es zurück zur Liste.
    if (v.active !== lid) { v.ringBack = lid; openRoom(lid); }
    ringOn(lid);
  }
  // Was die Chats bekommen: die VoIP-Kennung nur mit Zustimmung («Wake for calls»), die Meldungs-Kennung unabhängig davon.
  // v.voipRaw: was die App liefert; v.voip: was davon die Chats bekommen.
  function voipSpec() {
    const s = v.voip;
    return s && (s.t || s.n || s.x) ? s : null;
  }
  function tellFramesVoip() {
    const s = voipSpec();
    for (const f of v.frames.values()) try { f.iframe.contentWindow.postMessage({ type: 'voip', voip: s }, location.origin); } catch {}
  }
  function renderWake() {
    const show = NATIVE && !!(v.voipRaw && v.voipRaw.t);
    const on = !v.profileLost && !(v.profile && v.profile.wakeCalls === false); // Standard: ein
    $('h-wake-head').hidden = $('h-wake-row').hidden = $('h-wake-info').hidden = !show;
    $('h-wake-on').hidden = on;
    $('h-wake-off').hidden = !on;
  }
  async function setWake(on, quiet) {
    v.profile.wakeCalls = !!on;
    v.profile.wakeAsked = true;
    // Aus: die alte Kennung als «x» mitgeben; der Server entfernt sie dann aus allen Chats auf einmal.
    if (v.voipRaw) v.voip = on && !v.profileLost ? { ...v.voipRaw, x: null } : { ...v.voipRaw, t: null, x: v.voipRaw.t };
    if (v.profile) v.profile.vxDone = null; // neu aus- oder eingeschaltet: Abmelden steht (wieder) an
    let saved = !v.profileLost; // unlesbares Profil: es wird nichts gespeichert
    if (saved) { try { await saveProfile(); } catch { saved = false; } }
    tellFramesVoip(); // aus: die verbundenen Chats melden die Adresse beim Server ab (v: null)
    renderWake();
    if (!saved) { toast('Could not save this setting. It applies until Tikho is closed; try again.', 6000); return; }
    if (!quiet) toast(on ? 'Calls can now wake Tikho.' : 'Turned off. The wake-up address is removed from the server as soon as one of your chats is connected.', 5000);
  }
  // Kennungen der App holen und an die Chats geben (nur iOS-App; Apple liefert sie nach dem Start).
  // VoIP (Anrufe wecken) und Meldungen (neue Nachrichten) unabhängig voneinander.
  async function voipInit() {
    if (!NATIVE) return;
    try {
      let r = null;
      try { r = await window.Capacitor.nativePromise('CipherVoip', 'token', {}); } catch {}
      const t = { t: r && typeof r.token === 'string' && /^[0-9a-f]{64,200}$/.test(r.token) ? r.token : null, dev: !!(r && r.dev), b: r && typeof r.b === 'string' ? r.b.slice(0, 64) : null, n: null };
      // Meldungen für neue Nachrichten: fragt beim ersten Mal um Erlaubnis.
      try {
        const a = await window.Capacitor.nativePromise('CipherVoip', 'alerts', {});
        if (a && typeof a.token === 'string' && /^[0-9a-f]{64,200}$/.test(a.token)) { t.n = a.token; if (!t.t) { t.dev = !!a.dev; t.b = typeof a.b === 'string' ? a.b.slice(0, 64) : t.b; } }
      } catch {}
      window.Capacitor.nativePromise('CipherVoip', 'clearBadge', {}).catch(() => {});
      if (!t.t && !t.n) return;
      if (v.voipRaw && v.voipRaw.t === t.t && v.voipRaw.n === t.n) return;
      v.voipRaw = t;
      // Standard ein. Ausgeschaltet oder Profil unlesbar (Wahl unbekannt): kein Chat bekommt die Weckkennung.
      const wake = !!t.t && !v.profileLost && !(v.profile && v.profile.wakeCalls === false);
      // Aus: die alte Kennung nur so lange mitgeben, bis ein Chat sie beim Server abgemeldet hat (vx-done), nicht bei jeder Anmeldung.
      const done = v.profile && v.profile.vxDone === t.t;
      v.voip = { ...t, t: wake ? t.t : null, x: wake || !t.t || done ? null : t.t };
      tellFramesVoip();
      renderWake();
      // Einmal darauf hinweisen. Wer früher ausdrücklich «aus» gewählt hat, bleibt bei aus.
      if (wake && v.profile && !v.profile.wakeAsked && !v.temp) {
        v.profile.wakeAsked = true;
        try { await saveProfile(); } catch {}
        toast('Calls can wake Tikho when it is closed. You can turn this off in Settings › Calls.', 6000);
      }
    } catch {}
  }
  function showRingBanner(lid, text) {
    const rec = v.rooms.get(lid);
    v.ringLid = lid;
    $('h-ring-text').textContent = text + ' · ' + (rec ? rec.name : '');
    $('h-ring').hidden = false;
  }
  function hideRingBanner(lid) {
    if (v.ringLid !== lid) return;
    v.ringLid = null;
    $('h-ring').hidden = true;
  }

  // ---------- Dialoge ----------
  let editLid = null;
  let nameMode = null;
  function askName(mode) {
    nameMode = mode;
    $('h-name-title').textContent = mode === 'invite' ? 'You have been invited.' : 'New group';
    $('h-name-lead').textContent = mode === 'invite'
      ? 'Give this chat a name. Only you see it. The chat is saved encrypted on this device.'
      : 'Give the group a name. Only you see it. Then show the QR code: each code lets one person in, so show a new one for every member.';
    $('h-name-input').value = '';
    $('h-room-pass').value = '';
    $('h-name-btn').textContent = mode === 'invite' ? 'Join and save' : 'Create group';
    view('h-name');
  }
  async function submitName(e) {
    e.preventDefault();
    const btn = $('h-name-btn');
    busy(btn, true);
    try {
      const name = $('h-name-input').value;
      const pw = $('h-room-pass').value;
      $('h-room-pass').value = '';
      let invite = null;
      if (nameMode === 'invite') {
        invite = v.invite;
        v.invite = null;
        if (invite && await rejoin(invite)) return;
      }
      const rec = await newRoomRecord(name, pw, invite);
      if (invite) wipe(invite.secret);
      v.rooms.set(rec.lid, rec);
      await saveRoom(rec, true);
      renderList();
      openRoom(rec.lid);
    } catch {
      toast('Could not create the chat.');
    } finally {
      busy(btn, false);
    }
  }
  // Neue Einladung in einen schon gespeicherten Chat: Zugang mit dem frischen Ticket wiederherstellen.
  async function rejoin(invite) {
    const same = sorted().find((r) => r.secret === b64u.enc(invite.secret));
    if (!same) return false;
    wipe(invite.secret);
    same.ticket = invite.ticket;
    same.refused = false;
    same.joined = false;
    same.pwAsked = false; // neue Einladung: bei Abweisung wieder nach dem Raumkennwort fragen
    await saveRoom(same, true);
    dropFrame(same.lid);
    openRoom(same.lid);
    return true;
  }
  function cancelName() {
    if (nameMode === 'invite' && v.invite) { wipe(v.invite.secret); v.invite = null; }
    view('h-list');
  }

  function askEdit(lid) {
    const rec = v.rooms.get(lid);
    if (!rec) return;
    editLid = lid;
    $('h-edit-input').value = rec.name;
    $('h-edit-keep').value = [0, 1, 7, 30].includes(rec.keepDays) ? String(rec.keepDays) : '';
    $('h-edit-off').value = rec.offDays === 1 ? '1' : '30';
    $('h-edit-off-row').hidden = !!rec.self;
    $('h-edit-keep-hint').hidden = true;
    $('h-del-confirm').hidden = true;
    $('h-del-btn').hidden = false;
    view('h-edit');
  }
  function submitEdit(e) {
    e.preventDefault();
    const rec = v.rooms.get(editLid);
    if (!rec) return view('h-list');
    rec.name = cleanName($('h-edit-input').value) || rec.name;
    const kv = $('h-edit-keep').value;
    const keep = kv === '' ? null : Number(kv);
    const off = $('h-edit-off').value === '1' ? 1 : 30;
    const changed = (rec.keepDays ?? null) !== keep || (rec.offDays === 1 ? 1 : 30) !== off;
    if (keep === null) delete rec.keepDays; else rec.keepDays = keep;
    if (off === 30) delete rec.offDays; else rec.offDays = 1;
    if (keep === 0) { histDrop(rec.lid); if (rec.pv) rec.pv.t = previewText(rec, rec.pv.t); }
    else if (keep) histGet(rec.lid).then((h) => { if (histPrune(rec.lid, rec, h)) histSave(rec.lid); }).catch(() => {});
    saveRoom(rec);
    // Neue Einstellungen gelten ab dem nächsten Öffnen des Chats: Rahmen neu laden.
    if (changed && v.frames.has(editLid)) { dropFrame(editLid); ensureFrame(editLid); }
    const f = v.frames.get(editLid);
    if (f) f.iframe.contentWindow.postMessage({ type: 'name', name: rec.name }, location.origin);
    renderList();
    view('h-list');
  }
  const OFF_TODO = false;
  async function deleteRoom() {
    const lid = editLid;
    if (v.rooms.get(lid) && v.rooms.get(lid).self) { v.profile.noSelf = true; saveProfile(); }
    // Zuerst Push- und Weckadressen dieses Geräts beim Server abmelden. Läuft der Chat und bestätigt der Server
    // innerhalb von 4 s, ist das erledigt; sonst (offline, Chat nicht geladen) holt ein unsichtbarer Rahmen das nach.
    const rec = v.rooms.get(lid);
    // Notizen an sich selbst haben keine Server-Adressen; ein entfernter Chat hat beim Entfernen schon abgemeldet.
    let off = !rec || !!rec.self || !!rec.kicked;
    const f = v.frames.get(lid);
    if (!off && f && f.opened) {
      off = await new Promise((res) => {
        f.offDone = (ok) => { f.offDone = null; res(ok); };
        try { f.iframe.contentWindow.postMessage({ type: 'mbox-off' }, location.origin); } catch { res(false); }
        setTimeout(() => { if (f.offDone) f.offDone(false); }, 4000);
      });
    }
    // Nachholen über einen unsichtbaren Rahmen ist vorerst aus: Der Rahmen träte dem Chat mit der alten Identität bei
    // und wäre für die Kontakte sichtbar. Kommt mit einer eigenen Server-Nachricht zum Abmelden ohne Beitritt zurück.
    if (!off && OFF_TODO) {
      // Nur was der Rahmen zum Verbinden braucht, ohne Namen, Bilder und Verlauf.
      const keep = {
        lid: rec.lid, name: '', secret: rec.secret, password: rec.password, cred: rec.cred, nick: '', id: rec.id,
        verified: [], known: [], invited: rec.invited, ticket: rec.ticket, joined: rec.joined, created: rec.created, last: 0,
      };
      v.profile.offTodo = [...(v.profile.offTodo || []).filter((t) => t.rec.lid !== lid), { rec: keep, at: Date.now() }].slice(-16);
      await saveProfile();
      setTimeout(offTodoStart, 1000);
    }
    dropFrame(lid);
    v.rooms.delete(lid);
    const t = v.saveTimers.get(lid);
    if (t) clearTimeout(t.timer);
    v.saveTimers.delete(lid);
    await kvDel('r:' + lid);
    await histDrop(lid);
    renderList();
    view('h-list');
    toast('Chat deleted from this device.');
  }
  function offTodoOf(lid) {
    const l = (v.profile && v.profile.offTodo) || [];
    return l.find((t) => t && t.rec && t.rec.lid === lid) || null;
  }
  function offTodoDone(lid) {
    v.profile.offTodo = ((v.profile && v.profile.offTodo) || []).filter((t) => t && t.rec && t.rec.lid !== lid);
    if (!v.profile.offTodo.length) delete v.profile.offTodo;
    saveProfile();
    dropFrame(lid);
  }
  function offTodoStart() {
    if (!v.profile || !Array.isArray(v.profile.offTodo)) return;
    for (const t of [...v.profile.offTodo]) {
      if (!t || !t.rec || typeof t.rec.lid !== 'string' || v.rooms.has(t.rec.lid) || Date.now() - (t.at || 0) > 60 * 864e5) { offTodoDone(t && t.rec ? t.rec.lid : ''); continue; }
      if (!v.frames.has(t.rec.lid) && v.frames.size < MAX_LIVE) ensureFrame(t.rec.lid);
    }
  }
  // Unsichtbarer Rahmen eines gelöschten Chats: verbinden, abmelden, schliessen. Sonst nimmt er nichts entgegen.
  function onTodoFrame(t, lid, f, src, m) {
    if (m.type === 'ready') {
      const spec = { ...t.rec, myPic: null, vault: { bio: false }, dev: v.profile.dev, push: v.profile.push || null, voip: voipSpec() };
      src.postMessage({ type: 'open', spec }, location.origin);
      src.postMessage({ type: 'mbox-off' }, location.origin);
      if (f) { f.opened = true; clearTimeout(f.todoTimer); f.todoTimer = setTimeout(() => dropFrame(lid), 60000); }
    } else if (m.type === 'mbox-off-done') offTodoDone(lid);
  }

  function renderDuress() {
    const on = !!v.meta.duress;
    $('h-duress-state').textContent = on ? 'On' : 'Off';
    $('h-duress-set').hidden = on || !$('h-duress-form').hidden;
    $('h-duress-off').hidden = !on;
  }
  async function saveDuress(e) {
    e.preventDefault();
    const p1 = $('h-duress-1').value, p2 = $('h-duress-2').value;
    if (p1.length < 10) return toast('Use at least 10 characters.');
    if (p1 !== p2) return toast('The two entries do not match.');
    const clear = () => { $('h-duress-1').value = $('h-duress-2').value = ''; };
    if (!(await reauth('Set emergency passphrase', 'Enter your passphrase to set an emergency passphrase.'))) { clear(); return; }
    const btn = $('h-duress-save');
    busy(btn, true, 'Saving …');
    try {
      // Darf nicht die echte Passphrase sein: sonst würde Entsperren alles löschen.
      let same = false;
      try { await unseal(await passKek(p1, b64u.dec(v.meta.salt)), v.meta.wrap, VAULT_AAD).then((b) => { wipe(b); same = true; }); } catch {}
      if (same) { clear(); toast('This is your passphrase. Choose a different one.'); return; }
      const salt = rand(16);
      v.meta.duress = { salt: b64u.enc(salt), h: await duressHash(p1, salt) };
      await kvPut('meta', v.meta);
      $('h-duress-1').value = $('h-duress-2').value = '';
      $('h-duress-form').hidden = true;
      renderDuress();
      toast('Emergency passphrase saved.');
    } finally { busy(btn, false, 'Save emergency passphrase'); }
  }
  // Passphrase im entsperrten Zustand prüfen (Bestätigung, Passphrase ändern). Wie beim Entsperren läuft die
  // Notfall-Passphrase gleichzeitig mit: Wer sie hier eingibt, löscht alles. Fehlversuche bremsen mit wachsender
  // Wartezeit; nach 5 Fehlversuchen in Folge sperrt die App hart (danach nur noch mit der Passphrase).
  async function checkPass(pass, form, btn, label) {
    // Nur eine Prüfung samt Wartezeit zugleich, über alle Formulare: sonst liefen zwei Wartezeiten nebeneinander.
    if (v.passBusy) { toast('Please wait a moment.'); return null; }
    v.passBusy = true;
    try { return await checkPassOnce(pass, form, btn, label); } finally { v.passBusy = false; }
  }
  async function checkPassOnce(pass, form, btn, label) {
    const du = v.meta.duress;
    let ok = false, dh = '';
    try {
      const [kek, h] = await Promise.all([
        passKek(pass, b64u.dec(v.meta.salt)).catch(() => null),
        du ? duressHash(pass, b64u.dec(du.salt)).catch(() => '') : Promise.resolve(''),
      ]);
      dh = h;
      if (kek) { try { const b = await unseal(kek, v.meta.wrap, VAULT_AAD); ok = sameBytes(b, v.vkRaw); wipe(b); } catch {} }
    } catch {}
    if (du && dh && sameStr(dh, du.h)) {
      if (!(await eraseAll())) showEraseWait();
      return false;
    }
    if (ok) { v.passFails = 0; return true; }
    v.passFails = (v.passFails || 0) + 1;
    if (v.passFails >= 5) { v.passFails = 0; reauth.done = null; setHardLock(true); toast('Too many wrong passphrases. Tikho is locked.'); await lock(true); return false; }
    busy(btn, true, 'Wait …');
    await new Promise((r) => setTimeout(r, Math.min(800 * 2 ** (v.passFails - 1), 30000)));
    busy(btn, false, label);
    shake($(form));
    return false;
  }
  // Passphrase ändern: nur der Tresor-Kopf wird neu verpackt; Face ID und Notfall-Passphrase bleiben.
  async function changePass(e) {
    e.preventDefault();
    const old = $('h-chpass-old').value, p1 = $('h-chpass-1').value, p2 = $('h-chpass-2').value;
    if (p1.length < 10) return toast('Use at least 10 characters. A few random words are best.');
    if (p1 !== p2) return toast('The two new passphrases do not match.');
    const btn = $('h-chpass-save');
    busy(btn, true, 'Checking …');
    try {
      const r = await checkPass(old, 'h-chpass-form', btn, 'Change passphrase');
      if (r !== true) { $('h-chpass-old').value = $('h-chpass-1').value = $('h-chpass-2').value = ''; if (r === false && v.meta) toast('The current passphrase is wrong.'); return; }
      const du = v.meta.duress;
      if (du && sameStr(await duressHash(p1, b64u.dec(du.salt)), du.h)) { toast('That is your emergency passphrase. Choose a different one.'); return; }
      busy(btn, true, 'Encrypting …');
      const salt = rand(16);
      const kek = await passKek(p1, salt);
      if (!v.meta || !v.vkRaw) return; // inzwischen gesperrt oder gelöscht (Notfall-Passphrase): nichts zurückschreiben
      const meta = { ...v.meta, salt: b64u.enc(salt), iter: ITER, wrap: await seal(kek, v.vkRaw, VAULT_AAD) };
      if (!v.meta || !v.vkRaw) return;
      await kvPut('meta', meta);
      v.meta = meta;
      $('h-chpass-old').value = $('h-chpass-1').value = $('h-chpass-2').value = '';
      $('h-chpass-form').hidden = true; $('h-chpass-open').hidden = false;
      toast('Passphrase changed.');
    } finally { busy(btn, false, 'Change passphrase'); }
  }
  // Erneute Passphrase vor heiklen Schritten (Gerät verknüpfen, Notfall-Passphrase aus, Face ID ein):
  // Wer nur kurz ein entsperrtes Gerät in der Hand hat, kann so weder den Tresor klonen noch die Schutzmassnahmen lockern.
  function reauth(title, lead) {
    // Läuft schon eine Abfrage: sie zuerst ablehnen, damit nie eine fremde Eingabe einen anderen Schritt freigibt.
    if (typeof reauth.done === 'function') reauth.done(false);
    return new Promise((resolve) => {
      const prev = v.view === 'h-reauth' ? 'h-list' : v.view;
      $('h-reauth-title').textContent = title;
      $('h-reauth-lead').textContent = lead;
      $('h-reauth-in').value = '';
      reauth.done = (ok) => { reauth.done = null; $('h-reauth-in').value = ''; view(prev); resolve(ok); };
      view('h-reauth');
    });
  }
  async function submitReauth(e) {
    e.preventDefault();
    if (typeof reauth.done !== 'function') return;
    const done = reauth.done; // genau diese Abfrage; wurde sie inzwischen abgebrochen, gibt die Eingabe nichts frei
    const btn = $('h-reauth-btn');
    if (btn.disabled) return;
    busy(btn, true, 'Checking …');
    const pass = $('h-reauth-in').value;
    $('h-reauth-in').value = '';
    let ok = false;
    try { ok = await checkPass(pass, 'h-reauth-form', btn, 'Continue'); } finally { busy(btn, false, 'Continue'); }
    if (ok !== true) { if (ok === false && v.meta && reauth.done === done) toast('That passphrase is wrong.'); return; }
    if (reauth.done === done) done(true);
  }
  function sameBytes(a, b) { if (!a || !b || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
  async function duressOff() {
    if (!(await reauth('Turn off emergency passphrase', 'Enter your passphrase to turn off the emergency passphrase.'))) return;
    delete v.meta.duress;
    await kvPut('meta', v.meta);
    renderDuress();
    toast('Emergency passphrase turned off.');
  }

  // ---------- Benachrichtigungen (leerer Web Push) ----------
  // Nur wenn der Nutzer es einschaltet. Der Push enthält nichts; der Service Worker zeigt «New message».
  // iPhone: nur als Web-App auf dem Home-Bildschirm (iOS 16.4+). Native App: eigene Meldungs-Kennung über APNs (CipherVoip.alerts).
  const IOS = /iPhone|iPad/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  function pushSupported() {
    return location.protocol !== 'capacitor:' && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  }
  function renderPush() {
    const ok = pushSupported();
    const on = ok && !!v.profile.push && Notification.permission === 'granted';
    const iosTab = !ok && IOS && !standalone() && location.protocol !== 'capacitor:';
    $('h-push-row').hidden = !ok && !iosTab;
    $('h-push-head').hidden = !ok && !iosTab; // sonst bleibt in der App eine leere Überschrift stehen
    $('h-push-enable').hidden = on || !ok;
    $('h-push-disable').hidden = !on;
    $('h-push-hint').closest('details').hidden = !ok && !iosTab;
    if (iosTab) $('h-push-hint').closest('details').open = true;
    if (iosTab) $('h-push-hint').textContent = 'To get notifications on iPhone, add Tikho to your Home Screen (Share, then «Add to Home Screen») and open it from there.';
  }
  function tellFramesPush() {
    for (const f of v.frames.values()) try { f.iframe.contentWindow.postMessage({ type: 'push', ep: v.profile.push || null }, location.origin); } catch {}
  }
  async function pushSub(create) {
    const reg = await navigator.serviceWorker.register('/app/sw.js', { scope: '/app/' });
    await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub && create) {
      const r = await fetch('/app/push.json', { cache: 'no-store' });
      const k = (await r.json()).k;
      sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64u.dec(k) });
    }
    return sub;
  }
  async function enablePush() {
    const btn = $('h-push-enable');
    busy(btn, true);
    try {
      const perm = await Notification.requestPermission();
      if (perm !== 'granted') { toast('Notifications are blocked. Allow them in the system settings.'); return; }
      const sub = await pushSub(true);
      if (!sub) throw new Error('sub');
      v.profile.push = sub.endpoint;
      await saveProfile();
      tellFramesPush();
      toast('Notifications on.');
    } catch {
      toast('Notifications are not available here.');
    } finally {
      busy(btn, false);
      renderPush();
    }
  }
  async function disablePush() {
    try { const sub = await pushSub(false); if (sub) await sub.unsubscribe(); } catch {}
    v.profile.push = null;
    await saveProfile();
    tellFramesPush();
    renderPush();
    toast('Notifications off.');
  }
  // Nach dem Entsperren: hat der Browser die Anmeldung erneuert, die neue Adresse nachtragen.
  async function refreshPush() {
    if (!v.profile.push || !pushSupported() || Notification.permission !== 'granted') return;
    try {
      const sub = await pushSub(false);
      const ep = sub ? sub.endpoint : null;
      if (ep !== v.profile.push) { v.profile.push = ep; await saveProfile(); tellFramesPush(); }
    } catch {}
  }

  function renderSettings() {
    renderDuress();
    renderPush();
    renderWake();
    const on = hasBio();
    $('h-bio-state').textContent = bioName();
    $('h-bio-enable').hidden = on || !bioSupported();
    $('h-bio-disable').hidden = !on;
    $('h-bio-row').hidden = !on && !bioSupported();
    $('h-set-nick').value = v.profile.nick;
    $('h-prof-name').textContent = v.profile.nick;
    $('h-prof-init').textContent = initials(v.profile.nick);
    let hue = 0;
    for (const ch of v.profile.nick) hue = (hue * 31 + ch.codePointAt(0)) % 360;
    $('h-prof-avatar').style.setProperty('--hue', String(hue));
    setAvatarPic($('h-prof-avatar'), v.profile.photo);
    $('h-pic-choose').textContent = v.profile.photo ? 'Change photo' : 'Choose photo';
    $('h-pic-remove').hidden = !v.profile.photo;
    renderDevices();
  }
  async function saveNick(e) {
    e.preventDefault();
    v.profile.nick = cleanName($('h-set-nick').value) || v.profile.nick;
    await saveProfile();
    $('h-me').textContent = v.profile.nick;
    $('h-prof-name').textContent = v.profile.nick;
    toast('Name saved. It applies to new chats.');
  }
  // Löschen gilt erst als fertig, wenn IndexedDB es bestätigt. Bis dahin bleibt Tikho gesperrt,
  // und beim nächsten Start wird es wiederholt (ERASE_KEY).
  function deleteVaultDb() {
    return new Promise((res) => {
      let r;
      try { r = indexedDB.deleteDatabase('cipher-vault'); } catch { return res(false); }
      // «blocked» heisst: ein anderes Fenster hält die Datenbank noch offen. Es schliesst sie bei
      // «versionchange» (siehe db()), danach folgt «success». Höchstens 10 s warten.
      const t = setTimeout(() => res(false), 10000);
      r.onsuccess = () => { clearTimeout(t); res(true); };
      r.onerror = () => { clearTimeout(t); res(false); };
    });
  }
  async function eraseAll() {
    setHardLock(true);
    try { localStorage.setItem(ERASE_KEY, '1'); } catch {}
    // Zuerst alles anhalten, was noch schreiben könnte: Chat-Rahmen, fällige Speicherungen, Verlauf. Ohne
    // Tresorschlüssel bricht jeder noch laufende Speichervorgang ab (er prüft v.vk bzw. kann nicht versiegeln).
    for (const lid of [...v.frames.keys()]) dropFrame(lid);
    for (const t of v.saveTimers.values()) clearTimeout(t.timer);
    v.saveTimers.clear();
    for (const h of histCache.values()) { if (h.timer) clearTimeout(h.timer); h.timer = null; h.dirty = false; }
    wipe(v.vkRaw);
    v.vkRaw = null;
    v.vk = null;
    // Dann die Schlüsselverpackung: danach ist der Rest der Datenbank ohnehin unlesbar.
    try { await kvDel('meta'); } catch {}
    v.meta = null; // alte Schlüsselverpackung sofort aus dem Speicher, nicht erst nach der Datenbank
    // Ab hier öffnet niemand mehr die Datenbank, auch kein Speichervorgang, der schon unterwegs war.
    erasing = true;
    let nativeOk = true;
    if (NATIVE) { try { await nativeCall('remove', { erase: true }); } catch { nativeOk = false; } }
    try { if (dbp) (await dbp).close(); } catch {}
    dbp = null;
    const ok = await deleteVaultDb();
    wipeMemory();
    // Schlüsselbund: nach dem dritten Fehlversuch gilt es trotzdem als fertig; das Geheimnis allein öffnet ohne Tresor nichts.
    let tries = 0;
    try { tries = Number(localStorage.getItem(ERASE_KEY + '-n')) || 0; } catch {}
    if (!nativeOk) { tries += 1; try { localStorage.setItem(ERASE_KEY + '-n', String(tries)); } catch {} }
    if (!ok || (!nativeOk && tries < 3)) return false; // gesperrt lassen; beim nächsten Start erneut
    try { localStorage.removeItem(ERASE_KEY); localStorage.removeItem(ERASE_KEY + '-n'); localStorage.removeItem(TOUR_KEY); } catch {}
    setHardLock(false);
    if (navigator.clearAppBadge) navigator.clearAppBadge().catch(() => {});
    // Erst nach dem Löschen: Web-Push abmelden, sonst kommen weiter «New message»-Meldungen. Höchstens 1,5 s.
    try {
      await Promise.race([(async () => {
        const reg = navigator.serviceWorker && await navigator.serviceWorker.getRegistration();
        const sub = reg && reg.pushManager && await reg.pushManager.getSubscription();
        if (sub) await sub.unsubscribe();
        if (reg) await reg.unregister();
      })(), new Promise((r) => setTimeout(r, 1500))]);
    } catch {}
    location.replace('/app/');
    return true;
  }
  async function eraseFromSettings() {
    if (!(await eraseAll())) showEraseWait();
  }
  // Löschen noch offen: nur dieser Bildschirm, bis es bestätigt ist.
  function showEraseWait() {
    document.body.classList.remove('in-vault');
    $('frames').hidden = true;
    $('home').hidden = false;
    bindUi();
    view('h-erase-wait');
  }
  async function retryErase() {
    const b = $('h-erase-retry');
    busy(b, true, 'Clearing …');
    if (!(await eraseAll())) { busy(b, false, 'Try again'); shake(b); }
  }

  // ---------- Mehrere Geräte ----------
  // Jedes Gerät hat eigene Schlüssel. Das alte Gerät zeigt einen Einmal-Link; das neue verbindet sich
  // darüber Ende-zu-Ende. Das alte Gerät gibt erst frei, wenn dort der 6-stellige Code des neuen Geräts
  // eingegeben wurde (wer den Link abfängt, sieht nie den Code auf dem echten neuen Gerät).
  // Übertragen werden pro Chat: Raumschlüssel, ein frisches Zutritts-Ticket, Namen, Prüfungen und ein
  // Einmal-Token, mit dem sich das neue Gerät im Chat beim alten als eigenes Gerät ausweist.
  // Der Verlauf wird bewusst nicht übertragen: Das neue Gerät beginnt mit leeren Chats.
  const LINK_PEND_MS = 30 * 864e5;
  function guessDevName() {
    const ua = navigator.userAgent;
    const os = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) || (/Macintosh/.test(ua) && 'ontouchend' in document) ? 'iPad' : /Android/.test(ua) ? 'Android' : /Macintosh/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'Device';
    const br = /Edg\//.test(ua) ? 'Edge' : /CriOS|Chrome\//.test(ua) ? 'Chrome' : /FxiOS|Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
    return (standalone() ? 'App' : br) + ' on ' + os;
  }
  const IDK = /^[A-Za-z0-9_-]{43}~[A-Za-z0-9_-]{43}$/;
  // Laufende Abstimmung über die Admin-Liste und vorgemerkte Admin-Befehle: nur Identitäten, Listen davon und
  // die geprüften Felder eines Umzugs, sonst nichts.
  function cleanAdmVote(x) {
    if (!x || typeof x !== 'object' || !Number.isFinite(x.s) || !Array.isArray(x.v)) return null;
    const vv = x.v.filter((y) => Array.isArray(y) && typeof y[0] === 'string' && IDK.test(y[0]) && typeof y[1] === 'string' && y[1].length <= 32 * 88 && y[1].split(',').every((k) => IDK.test(k))).slice(0, 64).map((y) => [y[0], y[1]]);
    return vv.length ? { s: Math.min(x.s, Date.now()), v: vv } : null;
  }
  function cleanAdmPend(a) {
    const ids = (l, n) => (Array.isArray(l) ? l.filter((k) => typeof k === 'string' && IDK.test(k)).slice(0, n) : []);
    const out = [];
    for (const x of a.slice(0, 32)) {
      if (!x || typeof x !== 'object' || typeof x.k !== 'string' || !IDK.test(x.k)) continue;
      const nick = typeof x.nick === 'string' ? x.nick.slice(0, 64) : '';
      const m = x.m && typeof x.m === 'object' ? x.m : null;
      if (x.kind === 'kicked') out.push({ k: x.k, nick, kind: 'kicked', m: null });
      else if (x.kind === 'adm' && m && ids(m.list, 32).length) out.push({ k: x.k, nick, kind: 'adm', m: { list: ids(m.list, 32) } });
      else if (x.kind === 'move' && m && typeof m.s === 'string' && /^[A-Za-z0-9_-]{43}$/.test(m.s) && typeof m.c === 'string' && /^[0-9a-f]{64}$/.test(m.c)) {
        out.push({ k: x.k, nick, kind: 'move', m: { s: m.s, c: m.c, rm: ids(m.rm, 16), adm: ids(m.adm, 32), who: typeof m.who === 'string' ? m.who.slice(0, 64) : '' } });
      }
    }
    return out;
  }
  const H64 = /^[0-9a-f]{64}$/;
  const devId = (x) => (typeof x === 'string' && /^[0-9a-f]{16,32}$/.test(x) ? x : '');
  // Postfach dieses Geräts (Geheimnis, eigene Schlüssel) und die gemeldeten Postfächer der anderen.
  // Bleibt nur im verschlüsselten Tresor; wird beim Verknüpfen nie auf ein anderes Gerät kopiert.
  function cleanOff(o) {
    if (!o || typeof o !== 'object' || typeof o.s !== 'string' || !H64.test(o.s)) return null;
    const s = (x, max) => typeof x === 'string' && x.length <= max && /^[A-Za-z0-9_-]*$/.test(x);
    const keys = (Array.isArray(o.keys) ? o.keys : []).filter((k) => k && s(k.kid, 16) && Number(k.at) > 0 && s(k.x, 200) && s(k.xPub, 44) && s(k.qek, 2100) && s(k.qdk, 4300)).slice(-32) // wie rotateMbox: bis 31 Tage, täglich einer
      .map((k) => ({ kid: k.kid, at: Number(k.at), x: k.x, xPub: k.xPub, qek: k.qek, qdk: k.qdk }));
    const peers = (Array.isArray(o.peers) ? o.peers : []).filter((p) => Array.isArray(p) && IDK.test(p[0]) && p[1] && typeof p[1] === 'object').slice(-64).map(([k, p]) => {
      const q = {};
      if (s(p.mine, 44)) q.mine = p.mine;
      if (s(p.theirs, 44)) q.theirs = p.theirs;
      if (typeof p.a === 'string' && H64.test(p.a)) q.a = p.a;
      if (s(p.kid, 16)) q.kid = p.kid;
      if (s(p.x, 44)) q.x = p.x;
      if (s(p.q, 2100)) q.q = p.q;
      if (Number(p.at) > 0) q.at = Number(p.at);
      return [k, q];
    });
    const now = Date.now();
    const seen = (Array.isArray(o.seen) ? o.seen : []).filter((x) => Array.isArray(x) && s(x[0], 16) && Number.isFinite(x[1]) && (x[2] === undefined || s(x[2], 16)) && (x[3] === undefined || Number.isFinite(x[3]))).slice(-6000)
      .map((x) => (x[2] === undefined ? [x[0], Math.min(x[1], now)] : Number.isFinite(x[3]) ? [x[0], Math.min(x[1], now), x[2], Math.min(x[3], now + 300000)] : [x[0], Math.min(x[1], now), x[2]]));
    // Untergrenzen je Absender, nie weiter als 5 Minuten in der Zukunft (vorgestellte Uhr).
    const fl = {};
    // Ältere als 31 Tage fallen weg (wirkungslos), von den übrigen bleiben die 128 jüngsten.
    if (o.fl && typeof o.fl === 'object') for (const [k, t] of Object.entries(o.fl).filter(([k, t]) => s(k, 16) && Number.isFinite(t) && now - t <= 31 * 864e5).sort((a, b) => b[1] - a[1]).slice(0, 128)) fl[k] = Math.min(t, now + 300000);
    return { s: o.s, keys, peers, seen, floor: Number.isFinite(o.floor) ? Math.min(o.floor, now) : 0, fl };
  }
  function cleanDevState(m) {
    const out = {};
    if (Array.isArray(m.own)) out.own = m.own.filter((o) => o && IDK.test(o.k)).slice(0, 8).map((o) => ({ k: o.k, dev: devId(o.dev), name: cleanName(o.name || '') }));
    if (m.claims && typeof m.claims === 'object') {
      out.claims = {};
      for (const [k, l] of Object.entries(m.claims).slice(0, 64)) if (IDK.test(k) && Array.isArray(l)) out.claims[k] = l.filter((x) => typeof x === 'string' && IDK.test(x)).slice(0, 8);
    }
    if (m.par && typeof m.par === 'object') {
      out.par = {};
      for (const [c, p] of Object.entries(m.par).slice(-128)) if (IDK.test(c) && typeof p === 'string' && IDK.test(p) && c !== p) out.par[c] = p;
    }
    if (m.up === null || (typeof m.up === 'string' && IDK.test(m.up))) out.up = m.up;
    if (Array.isArray(m.gone)) out.gone = m.gone.filter((x) => typeof x === 'string' && IDK.test(x)).slice(-64);
    if (Array.isArray(m.revoked)) out.revoked = m.revoked.filter((x) => typeof x === 'string' && IDK.test(x)).slice(-64);
    if (Array.isArray(m.pend)) out.pend = m.pend.filter((p) => p && H64.test(p.h) && Number(p.exp) > Date.now()).slice(-32).map((p) => ({ h: p.h, exp: Number(p.exp), dev: devId(p.dev) }));
    if (m.claim === null || (typeof m.claim === 'string' && H64.test(m.claim))) out.claim = m.claim;
    return out;
  }

  function renderDevices() {
    const list = $('h-dev-list');
    list.replaceChildren();
    const me = el('li');
    const t = el('span', '', v.profile.dev.name);
    t.append(el('span', 'dev-sub', 'This device'));
    me.append(t);
    list.append(me);
    for (const d of v.profile.devices) {
      const li = el('li');
      const n = el('span', '', d.name);
      n.append(el('span', 'dev-sub', d.added ? 'Linked ' + new Date(d.added).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }) : 'Linked'));
      const b = el('button', 'btn', 'Remove');
      b.type = 'button';
      b.addEventListener('click', () => {
        if (b.dataset.sure) removeDevice(d.id);
        else { b.dataset.sure = '1'; b.textContent = 'Remove: sure?'; b.classList.add('danger'); }
      });
      li.append(n, b);
      list.append(li);
    }
  }
  async function removeDevice(id) {
    v.profile.devices = v.profile.devices.filter((d) => d.id !== id);
    await saveProfile();
    for (const rec of v.rooms.values()) {
      const keys = (rec.own || []).filter((o) => o.dev === id).map((o) => o.k);
      const pend = (rec.pend || []).filter((p) => p.dev !== id);
      if (!keys.length && pend.length === (rec.pend || []).length) continue;
      rec.own = (rec.own || []).filter((o) => o.dev !== id);
      rec.revoked = [...new Set([...(rec.revoked || []), ...keys])].slice(0, 64);
      rec.blocked = [...new Set([...(rec.blocked || []), ...keys])];
      rec.verified = (rec.verified || []).filter((k) => !keys.includes(k));
      rec.pend = pend;
      saveRoom(rec);
      const f = v.frames.get(rec.lid);
      if (f && f.opened) {
        f.iframe.contentWindow.postMessage({ type: 'pend', pend }, location.origin);
        if (keys.length) f.iframe.contentWindow.postMessage({ type: 'revoke', keys }, location.origin);
      }
    }
    renderDevices();
    toast('Device removed. Contacts stop sending to it once they are online with the device that linked it. It keeps what it already received.');
  }

  function linkFrame(spec) {
    const iframe = document.createElement('iframe');
    iframe.className = 'room-frame';
    iframe.hidden = true;
    iframe.setAttribute('referrerpolicy', 'no-referrer');
    iframe.title = 'Link';
    iframe.src = '/app/?room';
    v.link = { iframe, spec, mode: spec.link };
    $('frames').append(iframe);
  }
  function lockIfDue() {
    if (v.lockDue && !v.link && ![...v.frames.values()].some((f) => f.inCall)) setTimeout(lock, 0);
  }
  function closeLink() {
    setTimeout(lockIfDue, 0);
    stopScan();
    if (v.link) { try { v.link.iframe.contentWindow.postMessage({ type: 'lock' }, location.origin); } catch {} v.link.iframe.remove(); }
    v.link = null;
  }
  function endLink(msg) {
    closeLink();
    if (v.temp) { // abgebrochen, bevor es einen Tresor gab: alles Vorläufige weg
      v.temp = false;
      for (const lid of [...v.frames.keys()]) dropFrame(lid);
      wipeMemory();
      v.profile = null;
      clearLeftovers();
      if (msg) toast(msg);
      view('h-welcome');
      return;
    }
    if (msg) toast(msg);
    if (v.vk) { renderList(); view('h-list'); } else view('h-welcome');
  }

  // Anzeige beim Verknüpfen: zwei Geräte, Leitung, Fortschritt, übertragene Chats
  const CHECK_SVG = '<svg viewBox="0 0 16 16"><path d="M3 8.5l3.2 3.2L13 5"/></svg>';
  function lv(side, state, title) {
    $('h-link-' + side + '-viz').dataset.s = state;
    if (title) $('h-link-' + side + '-title').textContent = title;
  }
  function lvReset(side) {
    lv(side, 'wait');
    $('h-link-' + side + '-prog').hidden = true;
    $('h-link-' + side + '-prog').classList.remove('done');
    $('h-link-' + side + '-prog').firstElementChild.style.width = '0';
    $('h-link-' + side + '-items').replaceChildren();
  }
  function lvStep(side, i, n, name) {
    const pr = $('h-link-' + side + '-prog');
    pr.hidden = false;
    pr.firstElementChild.style.width = Math.round((n ? Math.min(i / n, 1) : 1) * 100) + '%';
    if (name == null) return;
    const li = el('li', '');
    li.append(el('span', '', String(name || 'Chat')));
    li.insertAdjacentHTML('beforeend', CHECK_SVG);
    const list = $('h-link-' + side + '-items');
    list.append(li);
    list.scrollTop = list.scrollHeight;
  }
  function lvDone(side, title) {
    lv(side, 'done', title);
    const pr = $('h-link-' + side + '-prog');
    pr.hidden = false;
    pr.classList.add('done');
    pr.firstElementChild.style.width = '100%';
  }
  function showDigits(box, code) {
    box.replaceChildren();
    [...code.slice(0, 3), ' ', ...code.slice(3)].forEach((d, i) => {
      const b = el('b', d === ' ' ? 'gap' : '', d === ' ' ? '' : d);
      b.style.setProperty('--i', i);
      box.append(b);
    });
  }
  const pause = (ms) => new Promise((r) => setTimeout(r, matchMedia('(prefers-reduced-motion: reduce)').matches ? Math.min(ms, 300) : ms));

  // Altes Gerät
  async function startLinkOut() {
    if (v.link) return;
    // Das neue Gerät bekommt alle Chats (nicht den Tresorschlüssel): nur mit der Passphrase.
    if (!(await reauth('Link a new device', 'The new device gets all your chats. Enter your passphrase to continue. Only link a device that is yours.'))) return;
    if (v.link) return;
    $('h-link-out-text').textContent = 'Preparing a one-time link …';
    for (const id of ['h-link-qr', 'h-link-out-link', 'h-link-copy', 'h-link-code-form']) $(id).hidden = true;
    $('h-link-code').value = '';
    lvReset('out');
    lv('out', 'wait', 'Link a new device');
    view('h-link-out');
    linkFrame({ link: 'host', nick: v.profile.nick, dev: v.profile.dev });
  }
  function drawQr(canvas, text) {
    const qr = qrcode(0, 'M');
    qr.addData(text);
    qr.make();
    const n = qr.getModuleCount();
    const px = Math.max(4, Math.floor(520 / (n + 8)));
    canvas.width = canvas.height = (n + 8) * px;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#0d0d0d';
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) ctx.fillRect((c + 4) * px, (r + 4) * px, px, px);
  }
  async function confirmLinkOut(e) {
    e.preventDefault();
    const L = v.link;
    if (!L || !L.code6 || L.offered) return;
    const typed = $('h-link-code').value.replace(/\D/g, '');
    if (typed !== L.code6) { endLink('The code did not match. Nothing was shared. Start again.'); return; }
    $('h-link-code-form').hidden = true;
    L.rooms = sorted().filter((r) => !r.refused && !r.self); // «Notes to self» bleibt auf dem Gerät
    L.offered = true;
    L.iframe.contentWindow.postMessage({ type: 'link-offer', n: L.rooms.length, names: L.rooms.slice(0, 50).map((r) => r.name) }, location.origin);
    $('h-link-out-text').textContent = 'Code correct. Now confirm on the new device that you want to add your chats there.';
  }
  // Nach der Zustimmung des neuen Geräts: jeden Chat einzeln mit frischem Ticket senden.
  async function sendLinkItems() {
    const L = v.link;
    const rooms = L.rooms || [];
    let i = 0;
    let sent = 0;
    for (const rec of rooms) {
      if (v.link !== L) return;
      i += 1;
      if (i === 1) lv('out', 'flow', 'Sending your chats');
      $('h-link-out-text').textContent = 'Sending chat ' + i + ' of ' + rooms.length + ' end-to-end encrypted …';
      const t = await requestTicket(rec.lid);
      if (v.link !== L) return;
      if (!t || !t.ticket || !IDK.test(t.me || '')) { (L.skipped || (L.skipped = [])).push(rec.name || 'Chat'); continue; } // nicht verschickt: dem anderen Gerät melden
      const token = hex(rand(32));
      const h = hex(new Uint8Array(await subtle.digest('SHA-256', enc.encode('sx-link|' + token))));
      rec.pend = [...(rec.pend || []).filter((p) => p.exp > Date.now()), { h, exp: Date.now() + LINK_PEND_MS, dev: L.peerDev.dev }].slice(-32);
      await saveRoom(rec, true);
      const f = v.frames.get(rec.lid);
      if (f) f.iframe.contentWindow.postMessage({ type: 'pend', pend: rec.pend }, location.origin);
      const own = Array.isArray(t.own) ? t.own.filter((o) => o && o.dev !== L.peerDev.dev) : [];
      L.iframe.contentWindow.postMessage({ type: 'link-item', item: {
        name: rec.name, secret: rec.secret, password: rec.password, nick: rec.nick, ticket: t.ticket, claim: token, up: t.me,
        verified: rec.verified || [], held: rec.held || [], blocked: rec.blocked || [], known: rec.known || [],
        admins: rec.admins || [], admVote: rec.admVote || null, ublock: rec.ublock || [], // sonst müsste das neue Gerät die Admins erst von irgendeinem Mitglied übernehmen
        claims: t.claims || rec.claims || {}, par: t.par || rec.par || {}, revoked: rec.revoked || [], gone: rec.gone || [],
        own: [{ k: t.me, dev: v.profile.dev.id, name: v.profile.dev.name }, ...own],
      } }, location.origin);
      sent += 1;
      lvStep('out', i, rooms.length, rec.name);
    }
    if (v.link !== L) return;
    L.newDev = L.peerDev;
    L.sent = sent;
    L.failed = (L.skipped || []).length;
    const devices = [{ id: v.profile.dev.id, name: v.profile.dev.name }, ...v.profile.devices.filter((d) => d.id !== L.peerDev.dev).map((d) => ({ id: d.id, name: d.name }))];
    // Nur der Tresor-Kopf (ohne Tresorschlüssel): Das neue Gerät prüft damit die Passphrase, die man dort
    // eintippt, und legt dann einen eigenen Tresorschlüssel an. Jedes Gerät hat so seinen eigenen Schlüssel.
    const vault = v.meta && v.meta.salt && v.meta.wrap ? { salt: v.meta.salt, iter: v.meta.iter || ITER, wrap: v.meta.wrap } : null;
    L.iframe.contentWindow.postMessage({ type: 'link-end', failed: L.failed, profile: { nick: v.profile.nick, devices, vault, failed: L.failed } }, location.origin);
    $('h-link-out-text').textContent = 'Waiting for the new device to confirm …';
  }
  function requestTicket(lid) { return frameAsk(lid, { type: 'mkticket' }); }
  function frameAsk(lid, msg) {
    return new Promise((resolve) => {
      const f = ensureFrame(lid);
      const nonce = hex(rand(8));
      const timer = setTimeout(() => { v.tickets.delete(nonce); resolve(null); }, 30000);
      v.tickets.set(nonce, (m) => { clearTimeout(timer); resolve(m); });
      const send = () => {
        if (!v.tickets.has(nonce)) return;
        if (f.opened) f.iframe.contentWindow.postMessage({ ...msg, nonce }, location.origin);
        else setTimeout(send, 200);
      };
      send();
    });
  }

  // Neues Gerät
  function parseLink(text) {
    const m = /#link\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})\s*$/.exec(String(text || '').trim());
    if (!m) return null;
    try {
      const sec = b64u.dec(m[1]); const tic = b64u.dec(m[2]);
      if (sec.length !== 32 || tic.length !== 32) return null;
      return { secret: sec, ticket: hex(tic), commit: m[3], link: true };
    } catch { return null; }
  }
  function submitLinkIn(e) {
    e.preventDefault();
    const l = parseLink($('h-link-input').value);
    $('h-link-input').value = '';
    if (!l) { toast('That is not a link from «Link a new device».'); return; }
    stopScan();
    if (v.vk) startLinkIn(l);
    else startFreshLink(l);
  }
  // QR-Codes scannen: in der iOS-App mit der Kamera von iOS, im Browser mit BarcodeDetector (wo vorhanden).
  let scanStream = null;
  let scanDone = null;
  const canScan = () => NATIVE || ('BarcodeDetector' in window && !!navigator.mediaDevices);
  async function scanQr(videoId, accept) {
    if (NATIVE) {
      let text = null;
      try { const r = await window.Capacitor.nativePromise('CipherScan', 'scan', {}); text = r && r.text; } catch (e) {
        if (/denied/.test(String((e && (e.message || e.code)) || e))) toast('Tikho may not use the camera. Allow it in Settings › Tikho › Camera.');
        return null;
      }
      const x = accept(text);
      if (!x) toast('That is not a Tikho code.');
      return x || null;
    }
    stopScan();
    return new Promise(async (resolve) => {
      scanDone = resolve;
      try {
        scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
        const vid = $(videoId);
        vid.srcObject = scanStream;
        vid.hidden = false;
        await vid.play();
        const det = new BarcodeDetector({ formats: ['qr_code'] });
        const tick = async () => {
          if (!scanStream) return;
          try {
            const x = (await det.detect(vid)).map((c) => accept(c.rawValue)).find(Boolean);
            if (x) { scanDone = null; stopScan(); resolve(x); return; }
          } catch {}
          setTimeout(tick, 250);
        };
        tick();
      } catch { toast('The camera is not available.'); stopScan(); }
    });
  }
  async function scanLink() {
    const l = await scanQr('h-link-video', parseLink);
    if (!l) return;
    if (v.vk) startLinkIn(l); else startFreshLink(l);
  }
  function stopScan() {
    if (scanStream) scanStream.getTracks().forEach((t) => t.stop());
    scanStream = null;
    for (const id of ['h-link-video', 'h-add-video']) { const vid = $(id); if (vid) { vid.srcObject = null; vid.hidden = true; } }
    if (scanDone) { const d = scanDone; scanDone = null; d(null); }
  }

  // ---------- Support: privater 1:1-Chat mit dem Tikho-Team ----------
  // Die Anfrage (Raumgeheimnis + ein eigener Zugangsschlüssel für den Support) wird an den fest
  // eingebauten Support-Schlüssel versiegelt: X25519 + ML-KEM-1024, daraus AES-256-GCM.
  // Der Server bekommt den Umschlag ohne Raum und ohne Absender im Inhalt und kann ihn nicht öffnen. Über Zeitpunkt,
  // IP-Adresse und die Zugangsanmeldung (grant) kurz davor kann er die Anfrage aber einem Raum zuordnen.
  const SUPPORT_PUB = { x: 'wppPYGll0VCsQNvldy_xKovx62CDXk3J5gJ2W8unMl0',
    q: 'lITNEqUNk9toPyNN9gSEvBB-KfmQdtabMXVJHnsQmylm06ZP9HMCduVwRkjMc1WZ9iRYTaZd67plH5iXowAZxQawMizLD-zD2ZYa3hVhTvQzI5OKr1RI1IyrynlVfIIJluqEcHSZGIFePDRHI9sSlAMjXdMs5WJplLw7qDBVYHfJyEip13CMilYeaoOZUMaFLmuFqeYXwRJ6APNS_BIpfiW6QIt0MuRjPaK3kvS79eVsBdqAPZZ35Eova0qvqFCNPenD7REbK-Nk7vR6uWFDFzwu0ONvaXfL0DRCyrY6zwCyFyl9p7oDLdYYRKwnYlVmjAk5X6C602GisgxAJtF36OA7fNQsoiVag4IS2vojObZh0jmLZIZ3EEFPqqRpToy8UOSNtqpGNgd4vcC9jPImUpSs81d0OXWEJThRCQW8DmqjRlPCmJSBBKxVW8mP7hwxtwW7KmaopUm_OMy4xGI_MpEJMNw6h3AHFIJpAlw8umE0UUMwJgKEpwJfW7NTaSuYaICxDRVz3HgOMtlTtTAPAcrECxA5UdNtjaJtGTisHSl76jmnTbRUQdZrqTJ-jHiCqGBOHCwfHdIXg7R7dttntNo05zOCvLiM6UKH8JytMvOStRMI-LJ9qVpuCTUhpGlAZ-igE6No_lOZoRglh8QQLZnAC4KzbdhCvCGNJluxLEnD_NZkmVGb_AFrmvxlHwahlAOSk-HN3HyIPGs524RSEUSFX3YiMlymxbFpSuWg1gsQiXpIq_kHlBSxulzPCzZB8bJGLpmc3gmLSpMmfhAlWbZ8TNO8k6xxust-yFlPJKox_ie1R5MbH_DFGqIIOKRZIVs_ukhe7IFsONHMaldDKQed3VGosZpCj7VYmwM0-rkvxvQwJYbLlsyIeCW4GyWMYyOjcJS1kXRG4YGElHzGVzyI9YY0hPm4QnVER1WKEBt7SNR_ARQCIKyBRdsTzagsxBfHaJe_dMaLnbYSMbZO40F-EwQDWMxhgzXC9nYxiNpD7WdMrKdgpgCRaeWANWFblWKxdnGL1hFpxSsWQwsCElID_VlBROEJXBY9NLeeHzU70CNA1vwHdyNDtfpZzbVQB2ebDPW3h3sFvSAlHaSxEGiT9VUWwpom53clu3Z047FQLYWeRGEiXZqBLCRmwIYSt7lew1zAwmon9_caS1CMxxVb8Qow-lB9ZXLAznd3u-zCewMjiFQyYmB2DurCX3BPDlQtAKyZp9fI4xE42ujDUwIdupuP-iCJIbRecJGo9NEEC_S2GYUXeiEwnzzFpUAAD0C-XLe0h3cbMqBehigC89p7dWrAHWeUMSV0b7mqwMmV6hu4QCaFCxRgjzxRD1iRFxQ5JuG3_9PM9FWbOeFh6pZ3OWJZoalAfFapv2Oubmlg_6WlDRhpfjzDboyZ7HTF75Avi4Il23fI8wIxcccB7oypHHNgQxZtm_JeEzdxXNxoFxVxyIV69VG9IVXBklDARaSnpXNO-fC10je-gEF-PDVKVwgjbnOrl3uF5kpHvXcvofRYEftd0EpsBGDFCUymyec1BKbDZmO3FICPDYeZsqknaLMKOMF0lcBD0-IPVAaeLAQSOYu6Z6M_UFk1KlFY8pdkhMEm4QRk2HQRY-hz0NsVwwiKMZFKljdpLIuP8qcWyiHMW2O7CAfKSKJdSzJdLTBFq1wbexoRjEYjVXJ5uQWU3TaK7-VxULpy2hiYTfxfe9KY3jZ5wNOqQqd5WVB32-AeTkAtRJULOtMDwTSlEfZ6BPtDQdF3CCmaQfOjV4qE57LAMUa2NdZh21HClcMDVFYG83NqpPBu_6t5jStTriaS8jx_o1MYImVFvJJgt3HFwWpgPxwJdWfFncyTihWPMPG7aOqK9uyKgCx7GTu-x2JcsKBTVNWKO-Mlfse7QwtTT2SadusP4UOBhggOZ2ox8mUNbuKAUHmMHEIyjbGSqBoff6QbIShQilVEd5Ij8PGyclRU9VibeZAdfdAn-UeW9CyK0DXPPymYBABiuwGcHVuTtsgGlEMGJcQXtLtsKtIs8WugkpMdysxNuIZYPWOtJyk_A6HMfIPCUzSbHR-vpeuEvdTt2TpkGrQWH321dkk' };
  const SUP_INFO = enc.encode('tikho-support-v1');
  const WS_URL = (NATIVE || location.protocol === 'https:' ? 'wss://' : 'ws://') + (NATIVE ? 'app.tikho.app' : location.host) + '/ws';
  const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
  async function supKey(ss1, ss2, salt, use) {
    const ikm = cat(ss1, ss2);
    const hk = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
    wipe(ikm); wipe(ss1);
    return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: SUP_INFO }, hk, { name: 'AES-GCM', length: 256 }, false, use);
  }
  async function sealSupport(obj) {
    const eph = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const ephPub = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
    const sx = await subtle.importKey('raw', b64u.dec(SUPPORT_PUB.x), { name: 'X25519' }, false, []);
    const ss1 = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: sx }, eph.privateKey, 256));
    const { cipherText, sharedSecret } = SXPQ.kem.encapsulate(b64u.dec(SUPPORT_PUB.q));
    const key = await supKey(ss1, sharedSecret, ephPub, ['encrypt']);
    const iv = rand(12);
    const pt = enc.encode(JSON.stringify(obj));
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: SUP_INFO }, key, pt));
    wipe(pt);
    return b64u.enc(cat(ephPub, cipherText, iv, ct));
  }
  // Desk-Key: «tikho-desk:» + 32 zufällige Bytes; alle Schlüssel werden daraus abgeleitet.
  const X_PKCS8 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
  function deskStr(str) {
    const t = String(str || '').replace(/[\s\u200b-\u200d\ufeff]/g, '').replace(/^tikho-desk:/i, '');
    if (!/^[A-Za-z0-9_-]{43}$/.test(t)) return null;
    try { return b64u.dec(t).length === 32 ? t : null; } catch { return null; }
  }
  async function parseDesk(str) {
    const t = deskStr(str);
    if (!t) return null;
    const d = async (alg, label) => new Uint8Array(await subtle.digest(alg, enc.encode('tikho-desk-' + label + '|' + t)));
    const xs = await d('SHA-256', 'x');
    const q = SXPQ.kem.keygenFrom(await d('SHA-512', 'q'));
    return { x: cat(X_PKCS8, xs), q: q.secretKey, f: hex(await d('SHA-256', 'f')) };
  }
  async function openSupport(box, desk) {
    const b = b64u.dec(box);
    if (b.length < 32 + 1568 + 12 + 17) throw new Error('short');
    const ephPub = b.slice(0, 32); const kct = b.slice(32, 1600); const iv = b.slice(1600, 1612); const ct = b.slice(1612);
    const priv = await subtle.importKey('pkcs8', desk.x, { name: 'X25519' }, false, ['deriveBits']);
    const pub = await subtle.importKey('raw', ephPub, { name: 'X25519' }, false, []);
    const ss1 = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));
    const key = await supKey(ss1, SXPQ.kem.decapsulate(kct, desk.q), ephPub, ['decrypt']);
    return JSON.parse(dec.decode(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: SUP_INFO }, key, ct)));
  }
  // Kurze eigene Verbindung zum Server, ohne Raum: done(msg) liefert undefined, solange es weitergeht.
  function wsOnce(first, done, ms = 15000) {
    return new Promise((resolve) => {
      let ws; let fin = false;
      const end = (val) => { if (fin) return; fin = true; clearTimeout(t); try { ws.close(); } catch {} resolve(val); };
      const t = setTimeout(() => end(null), ms);
      try { ws = new WebSocket(WS_URL); } catch { end(null); return; }
      ws.onopen = () => ws.send(JSON.stringify(first));
      ws.onmessage = (ev) => { let m; try { m = JSON.parse(ev.data); } catch { return; } const r = done(m, ws); if (r !== undefined) end(r); };
      ws.onclose = () => end(null);
      ws.onerror = () => end(null);
    });
  }
  async function contactSupport() {
    let rec = [...v.rooms.values()].find((r) => r.support);
    if (!rec) {
      rec = await newRoomRecord('Tikho Support', '', null);
      rec.support = true;
      rec.supCred = hex(rand(32));
      v.rooms.set(rec.lid, rec);
      await saveRoom(rec, true);
      renderList();
    }
    openRoom(rec.lid);
    if (!rec.supSent) sendSupport(rec).catch(() => toast('Could not reach support. Open this chat again to retry.'));
  }
  async function reportToSupport(text) {
    await contactSupport();
    const rec = [...v.rooms.values()].find((r) => r.support);
    if (!rec) return;
    const f = v.frames.get(rec.lid);
    if (f && f.opened) f.iframe.contentWindow.postMessage({ type: 'prefill', text }, location.origin);
    else v.prefill = { lid: rec.lid, text };
  }
  async function sendSupport(rec) {
    if (rec.supBusy) return;
    rec.supBusy = true;
    try {
      const h = hex(new Uint8Array(await subtle.digest('SHA-256', enc.encode('sx-cred|' + rec.supCred))));
      const g = await frameAsk(rec.lid, { type: 'mkgrant', h });
      if (!g || !g.ok) { toast('Could not reach support. Open this chat again to retry.'); return; }
      const box = await sealSupport({ v: 1, s: rec.secret, c: rec.supCred });
      const ok = await wsOnce({ type: 'sdrop', box }, (m) => (m.type === 'sdrop' ? m.ok === true : undefined));
      if (!ok) { toast('Could not reach support. Open this chat again to retry.'); return; }
      rec.supSent = Date.now();
      rec.supCred = null; // liegt jetzt nur noch versiegelt beim Support
      saveRoom(rec, true);
      toast('Request sent. Support will join this chat.');
    } finally { rec.supBusy = false; }
  }
  // Support-Pult (nur auf dem Gerät des Teams, mit dessen geheimem Schlüssel): holt Anfragen ab.
  async function deskPoll() {
    const desk = await parseDesk(v.profile && v.profile.desk);
    if (!desk || v.deskBusy || !v.vk || v.temp) return;
    v.deskBusy = true;
    try {
      const items = await wsOnce({ type: 'sfetch', k: desk.f }, (m) => (m.type === 'sbox' && Array.isArray(m.items) ? m.items : undefined));
      if (!items || !items.length) return;
      const done = []; let added = 0;
      for (const it of items) {
        if (!it || typeof it.id !== 'string' || typeof it.box !== 'string') continue;
        let o = null;
        try { o = await openSupport(it.box, desk); } catch { done.push(it.id); continue; } // nicht für uns: verwerfen
        done.push(it.id);
        if (!o || typeof o.s !== 'string' || !/^[0-9a-f]{64}$/.test(o.c || '')) continue;
        if ([...v.rooms.values()].some((r) => r.secret === o.s)) continue;
        try { if (b64u.dec(o.s).length !== 32) continue; } catch { continue; }
        const rec = await newRoomRecord('Support request', '', null);
        rec.secret = o.s; rec.cred = o.c; rec.desk = true; rec.auto = true;
        v.rooms.set(rec.lid, rec);
        await saveRoom(rec, true);
        added += 1;
      }
      if (done.length) await wsOnce({ type: 'sack', k: desk.f, ids: done }, (m) => (m.type === 'sacked' ? true : undefined));
      if (added) {
        renderList();
        sorted().filter((r) => r.desk).slice(0, 8).forEach((r) => ensureFrame(r.lid));
        toast(added === 1 ? 'New support request.' : added + ' new support requests.');
      }
    } finally { v.deskBusy = false; }
  }
  function renderDesk() {
    const on = !!deskStr(v.profile.desk);
    $('h-desk').hidden = !on;
    $('h-desk-state').textContent = on ? 'Support desk active on this device' : '';
  }
  // Freischalten nur durch Scannen des geheimen Desk-QR-Codes (kein Eingabefeld für alle).
  function activateDesk(k) {
    v.profile.desk = 'tikho-desk:' + k;
    saveProfile(); renderDesk(); deskPoll().catch(() => {});
    toast('Support desk active. Requests arrive within a minute.');
  }


  // ---------- Neuer Chat per Code: zeigen oder scannen ----------
  // Einladungscode aus einem gescannten Text: …/app/#<Raumgeheimnis>.<Einmal-Ticket>
  function parseInvite(text) {
    const m = /#([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})\s*$/.exec(String(text || '').trim());
    if (!m) return null;
    try {
      const secret = b64u.dec(m[1]); const ticket = b64u.dec(m[2]);
      if (secret.length !== 32 || ticket.length !== 32) return null;
      return { secret, ticket: hex(ticket) };
    } catch { return null; }
  }
  function showAdd() {
    $('h-add-scan').hidden = !canScan();
    $('h-add-noscan').hidden = canScan();
    view('h-add');
  }
  // Chat, der den Namen des Gegenübers übernimmt, sobald es beigetreten ist.
  async function addAutoRoom(invite) {
    const rec = await newRoomRecord('', '', invite);
    rec.name = 'New contact';
    rec.auto = true;
    if (!invite) rec.codeAt = Date.now(); // eigener Code: erst in der Liste, wenn jemand beitritt
    if (invite) wipe(invite.secret);
    v.rooms.set(rec.lid, rec);
    await saveRoom(rec, true);
    renderList();
    openRoom(rec.lid);
  }
  async function showMyCode() {
    try { await addAutoRoom(null); } catch { toast('Could not create the chat.'); }
  }
  async function scanContact() {
    const code = await scanQr('h-add-video', (t) => parseInvite(t) || (parseLink(t) ? 'link' : null) || (/^\s*tikho-desk:/i.test(t || '') && deskStr(t) ? { desk: deskStr(t) } : null));
    if (!code) return;
    if (code.desk) { activateDesk(code.desk); return; }
    if (code === 'link') { toast('That code links one of your own devices. Open it under «Link to my other device».'); return; }
    try {
      if (await rejoin(code)) return;
      await addAutoRoom(code);
    } catch { toast('Could not join the chat.'); }
  }
  // Neues Gerät ohne Tresor: erst verknüpfen, mit einem vorläufigen Schlüssel nur im Speicher.
  // Die Passphrase kommt am Schluss: dieselbe wie auf dem anderen Gerät (geprüft an dessen Tresor-Kopf).
  async function startFreshLink(l) {
    { let pend = false; try { pend = localStorage.getItem(ERASE_KEY) === '1'; } catch {} if (pend) { showEraseWait(); return; } } // Löschen noch offen: nichts Neues anlegen
    await clearLeftovers();
    v.vkRaw = rand(32);
    v.vk = await aesKey(v.vkRaw);
    v.temp = true;
    v.profile = { nick: 'Me', dev: { id: hex(rand(12)), name: guessDevName() }, devices: [] };
    startLinkIn(l);
  }
  function startLinkIn(l) {
    if (v.link) return;
    $('h-link-run-text').textContent = 'Connecting to your other device …';
    $('h-link-run-code').hidden = true;
    lvReset('run');
    lv('run', 'wait', 'Linking …');
    view('h-link-run');
    $('h-link-offer').hidden = true;
    linkFrame({ link: 'guest', secret: b64u.enc(l.secret), ticket: l.ticket, commit: l.commit, nick: v.profile.nick, dev: v.profile.dev });
    wipe(l.secret);
    v.link.queue = Promise.resolve();
    v.link.added = 0;
    v.link.fresh = v.rooms.size === 0;
  }
  // Ein übertragener Chat: sofort speichern und verbinden (das Ticket gilt 10 Minuten).
  async function importOne(it) {
    const L = v.link;
    if (!L || !it || typeof it !== 'object') return;
    if (typeof it.secret !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(it.secret) || !H64.test(it.ticket || '') || !H64.test(it.claim || '') || !IDK.test(it.up || '')) return;
    const ex = sorted().find((r) => r.secret === it.secret);
    if (ex && ex.joined) return; // schon auf diesem Gerät und beigetreten
    // Schon da, aber nie beigetreten (z. B. beim letzten Verknüpfen abgewiesen): mit dem neuen Ticket erneut versuchen.
    if (ex) {
      Object.assign(ex, cleanDevState({ own: it.own, claims: it.claims, par: it.par, up: it.up, revoked: it.revoked, gone: it.gone, claim: it.claim }));
      ex.ticket = it.ticket; ex.refused = false; ex.revoked = []; ex.pend = [];
      if (v.frames && v.frames.has(ex.lid)) dropFrame(ex.lid);
      await saveRoom(ex, true);
      const ok = await new Promise((res) => {
        const t = setTimeout(() => { v.joinWait.delete(ex.lid); res(false); }, 20000);
        v.joinWait.set(ex.lid, (ok) => { clearTimeout(t); res(ok); });
        ensureFrame(ex.lid);
      });
      if (ok) L.added += 1; else L.failed = (L.failed || 0) + 1;
      return;
    }
    const rec = await newRoomRecord(String(it.name || ''), typeof it.password === 'string' ? it.password.slice(0, 256) : '', { secret: b64u.dec(it.secret), ticket: it.ticket });
    const ids = (a) => (Array.isArray(a) ? a.filter((x) => typeof x === 'string' && IDK.test(x)).slice(0, 64) : []);
    rec.nick = cleanName(it.nick || '') || v.profile.nick;
    rec.verified = ids(it.verified);
    rec.held = ids(it.held);
    rec.blocked = ids(it.blocked);
    rec.ublock = ids(it.ublock);
    const adm = ids(it.admins).slice(0, 32);
    if (adm.length) rec.admins = adm;
    // Läuft dort noch die Abstimmung über die Admins, läuft sie hier weiter (die vorläufige Liste gilt nicht als fest).
    const av = cleanAdmVote(it.admVote);
    if (av) rec.admVote = av; else delete rec.admVote;
    rec.known = Array.isArray(it.known) ? it.known.filter((p) => Array.isArray(p) && typeof p[0] === 'string' && IDK.test(p[0]) && typeof p[1] === 'string').slice(0, 64).map((p) => [p[0], cleanName(p[1])]) : [];
    Object.assign(rec, cleanDevState({ own: it.own, claims: it.claims, par: it.par, up: it.up, revoked: it.revoked, gone: it.gone, claim: it.claim }));
    rec.revoked = [];
    rec.pend = [];
    rec.fresh = false;
    v.rooms.set(rec.lid, rec);
    await saveRoom(rec, true);
    L.got = (L.got || 0) + 1;
    $('h-link-run-text').textContent = 'Chat ' + L.got + (L.total ? ' of ' + L.total : '') + ' received';
    lvStep('run', L.got, L.total || L.got, rec.name);
    const ok = await new Promise((res) => {
      const t = setTimeout(() => { v.joinWait.delete(rec.lid); res(false); }, 20000);
      v.joinWait.set(rec.lid, (ok) => { clearTimeout(t); res(ok); });
      ensureFrame(rec.lid);
    });
    // Erst nach dem Beitritt zählt der Chat als hinzugefügt.
    if (ok) L.added += 1; else L.failed = (L.failed || 0) + 1;
  }
  function linkFailNote() {
    const f = v.link && v.link.failed;
    return f ? ' ' + f + ' chat' + (f === 1 ? '' : 's') + ' could not be joined yet; ' + (f === 1 ? 'it shows' : 'they show') + ' in your list.' : '';
  }
  async function finishLinkIn(profile) {
    if (profile && typeof profile === 'object') {
      if (v.link.fresh && typeof profile.nick === 'string' && cleanName(profile.nick)) v.profile.nick = cleanName(profile.nick);
      const known = new Set(v.profile.devices.map((d) => d.id));
      for (const d of Array.isArray(profile.devices) ? profile.devices.slice(0, 8) : []) {
        const id = devId(d && d.id);
        if (id && id !== v.profile.dev.id && !known.has(id)) { v.profile.devices.push({ id, name: cleanName(d.name || '') || 'Other device', added: Date.now() }); known.add(id); }
      }
      await saveProfile();
      // Chats, die das andere Gerät gar nicht verschicken konnte, gehören zu den Fehlschlägen.
      const pre = Number(profile.failed);
      if (Number.isInteger(pre) && pre > 0 && pre <= 500) v.link.failed = (v.link.failed || 0) + pre;
    }
    const n = v.link.added;
    const fail = linkFailNote();
    const report = (type) => { try { v.link.iframe.contentWindow.postMessage({ type, added: n, failed: v.link.failed || 0 }, location.origin); } catch {} };
    if (v.temp) {
      // Neues Gerät: «fertig» erst melden, wenn der Tresor dauerhaft angelegt ist; sonst als vorläufig.
      const vt = profile && profile.vault;
      v.hostVault = vt && typeof vt.salt === 'string' && vt.wrap && typeof vt.wrap.iv === 'string' && typeof vt.wrap.ct === 'string' && vt.iter === ITER ? vt : null;
      // Den Tresorschlüssel des anderen Geräts nie übernehmen (ältere Versionen schicken ihn noch mit):
      // Dieses Gerät fragt die Passphrase ab und legt einen eigenen Schlüssel an.
      if (v.hostVault) delete v.hostVault.key;
      report('link-pending');
      lvDone('run', 'Linked');
      $('h-link-run-text').textContent = (n ? n + ' chat' + (n === 1 ? '' : 's') + ' on this device. End-to-end encrypted.' : 'This device is linked.') + fail;
      $('h-link-run-cancel').hidden = true;
      await pause(1600);
      $('h-link-run-cancel').hidden = false;
      closeLink();
      v.linkedN = n;
      if (!v.hostVault) { $('h-pass1').value = $('h-pass2').value = ''; view('h-create'); return; }
      $('h-link-pass-in').value = '';
      view('h-link-pass');
      if (!matchMedia('(pointer: coarse)').matches) $('h-link-pass-in').focus();
      return;
    }
    report('link-result'); // bestehender Tresor: die Chats sind gespeichert
    lvDone('run', 'Linked');
    $('h-link-run-text').textContent = (n ? n + ' chat' + (n === 1 ? '' : 's') + ' added.' : 'This device is linked.') + fail;
    await pause(fail ? 2600 : 1400);
    endLink((n ? n + ' chat' + (n === 1 ? '' : 's') + ' added. Your contacts see this device as you once your other device is online too.' : 'Device linked.' + (fail ? '' : ' There were no new chats to add.')) + fail);
  }

  async function submitLinkPass(e) {
    e.preventDefault();
    const hv = v.hostVault;
    if (!v.temp || !hv) return;
    const btn = $('h-link-pass-btn');
    const pass = $('h-link-pass-in').value;
    busy(btn, true, 'Checking …');
    try {
      const other = await unseal(await passKek(pass, b64u.dec(hv.salt)), hv.wrap, VAULT_AAD);
      wipe(other); // nur zur Prüfung; dieses Gerät legt mit writeVault einen eigenen Tresorschlüssel an
    } catch {
      await new Promise((r) => setTimeout(r, 800));
      busy(btn, false, 'Continue');
      $('h-link-pass-in').select();
      shake($('h-link-pass-form'));
      return toast('That is not the passphrase of your other device.');
    }
    try { await writeVault(pass); } catch { busy(btn, false, 'Continue'); return toast('Could not save on this device.'); }
    $('h-link-pass-in').value = '';
    busy(btn, false, 'Continue');
    linkedDone();
  }
  function linkedDone() {
    v.temp = false;
    v.hostVault = null;
    setHardLock(false);
    afterUnlock(true);
    // Chat-Liste erscheint gestaffelt, damit sichtbar wird, was gerade angekommen ist
    const list = $('h-rooms');
    [...list.children].forEach((r, i) => r.style.setProperty('--i', Math.min(i, 12)));
    list.classList.add('enter');
    setTimeout(() => list.classList.remove('enter'), 1600);
  }

  function onLinkFrame(m, src) {
    const L = v.link;
    if (!L) return;
    switch (m.type) {
      case 'ready':
        src.postMessage({ type: 'open', spec: L.spec }, location.origin);
        break;
      case 'link-code':
        if (L.mode !== 'host' || typeof m.link !== 'string') return;
        L.code = m.link;
        drawQr($('h-link-qr'), m.link);
        $('h-link-out-link').textContent = m.link;
        for (const id of ['h-link-qr', 'h-link-out-link', 'h-link-copy']) $(id).hidden = false;
        lv('out', 'qr');
        $('h-link-copy').textContent = 'Copy link';
        $('h-link-out-text').textContent = 'On the new device, open Tikho and choose «Link to my other device». Scan this code or paste the link. It works once, for 10 minutes.';
        break;
      case 'link-peer':
        if (typeof m.code !== 'string' || !/^\d{6}$/.test(m.code)) return;
        L.code6 = m.code;
        L.peerDev = m.dev && typeof m.dev === 'object' ? { dev: devId(m.dev.dev), name: cleanName(m.dev.name || '') || 'New device' } : { dev: '', name: 'New device' };
        if (L.mode === 'host') {
          for (const id of ['h-link-qr', 'h-link-out-link', 'h-link-copy']) $(id).hidden = true;
          lv('out', 'code', 'Check the code');
          $('h-link-out-text').textContent = 'A device has connected. Enter the 6-digit code that the new device shows. Only then is anything shared.';
          $('h-link-code-form').hidden = false;
          if (!matchMedia('(pointer: coarse)').matches) $('h-link-code').focus();
        } else {
          $('h-link-run-text').textContent = 'Enter this code on your other device:';
          lv('run', 'code', 'Your code');
          showDigits($('h-link-run-code'), m.code);
          $('h-link-run-code').hidden = false;
        }
        break;
      case 'link-offer': {
        if (L.mode !== 'guest' || L.offerSeen) return;
        L.offerSeen = true;
        $('h-link-run-code').hidden = true;
        const n = Number(m.n) || 0;
        L.total = n;
        lv('run', 'code', n ? 'Add your chats?' : 'Link this device?');
        $('h-link-accept').textContent = n ? 'Yes, this is my device: add the chats' : 'Yes, this is my device: link it';
        $('h-link-run-text').textContent = '«' + (L.peerDev ? L.peerDev.name : 'Your other device') + '» ' + (n ? 'wants to add ' + n + ' chat' + (n === 1 ? '' : 's') + (v.rooms.size ? ' to the chats on this device' : ' to this device') : 'wants to link with this device. It has no chats yet') + '. Only continue if that is your own device.';
        const list = $('h-link-offer-list');
        list.replaceChildren();
        for (const name of (Array.isArray(m.names) ? m.names : []).slice(0, 50)) list.append(el('li', '', name));
        // Immer selbst bestätigen: Der 6-stellige Code schützt nur das abgebende Gerät. Ein Link
        // von einem Fremden (der beide Seiten kontrolliert) darf hier nichts ungefragt einspielen.
        $('h-link-offer').hidden = false;
        break;
      }
      case 'link-go':
        if (L.mode === 'host' && L.offered && !L.going) { L.going = true; sendLinkItems().catch(() => endLink('Linking failed. Try again.')); }
        break;
      case 'link-item':
        if (L.mode === 'guest' && L.accepted && L.added < 500) { const it = m.item; L.queue = L.queue.then(() => importOne(it)).catch(() => { L.failed = (L.failed || 0) + 1; }); }
        break;
      case 'link-done':
        if (L.mode === 'guest' && L.accepted && !L.importing) { L.importing = true; L.queue.then(() => finishLinkIn(m.profile)).catch(() => endLink('Could not save the linked chats.')); }
        break;
      case 'link-sent':
        if (L.mode === 'host' && L.newDev && !L.finished) {
          L.finished = true;
          const d = L.newDev;
          if (d.dev && !v.profile.devices.some((x) => x.id === d.dev)) v.profile.devices.push({ id: d.dev, name: d.name, added: Date.now() });
          saveProfile();
          lvDone('out', 'Linked');
          const got = m.added != null ? m.added : L.sent || 0;
          const failed = m.failed || 0;
          const names = (L.skipped || []).slice(0, 5).map((x) => '«' + x + '»').join(', ');
          $('h-link-out-text').textContent = m.pending ? '«' + d.name + '» received your chats.' : '«' + d.name + '» now has your chats.';
          const head = m.pending
            ? '«' + d.name + '» received ' + got + ' chat' + (got === 1 ? '' : 's') + '. It keeps them once a passphrase is entered there.'
            : '«' + d.name + '» is linked with ' + got + ' chat' + (got === 1 ? '' : 's') + '. It appears to your contacts as you.';
          const tail = failed ? ' ' + failed + ' chat' + (failed === 1 ? '' : 's') + ' could not be added there yet' + (names ? ' (not sent: ' + names + ')' : '') + '. Link again later to retry.' : '';
          pause(1600).then(() => { if (v.link === L) endLink(head + tail); });
        }
        break;
      case 'link-fail':
        if (L.importing || L.finished) return;
        endLink(m.why === 'used' ? 'This link was already used or has expired. Create a new one on your other device.' : m.why === 'commit' ? 'This link does not match the device that answered. Nothing was shared.' : m.why === 'left' ? 'The other device ended the linking.' : 'The connection for linking was lost. Try again.');
        break;
      default:
    }
  }

  // ---------- Sperren / Panik ----------
  function wipeMemory() {
    for (const h of histCache.values()) if (h.timer) clearTimeout(h.timer);
    histCache.clear();
    wipe(v.vkRaw);
    v.vkRaw = null;
    v.vk = null;
    v.rooms.clear();
  }
  async function lock(byHand) {
    if (byHand === true) setHardLock(true);
    // Sofort nichts mehr zeigen, auch während noch gespeichert wird.
    document.body.classList.add('veiled');
    $('home').hidden = true;
    $('frames').hidden = true;
    ringOff();
    try { await flushSaves(); } catch {}
    for (const lid of [...v.frames.keys()]) dropFrame(lid);
    wipeMemory();
    location.replace('/app/');
  }
  function panic() {
    // Danach nur noch mit der Passphrase: Face ID wird wie nach dem Schloss-Symbol nicht mehr angeboten.
    if (v.meta) setHardLock(true);
    ringOff();
    for (const lid of [...v.frames.keys()]) dropFrame(lid);
    wipeMemory();
    document.body.replaceChildren();
    location.replace('about:blank');
  }

  // ---------- Oberfläche ----------
  let bound = false;
  function bindUi() {
    if (bound) return;
    bound = true;
    window.addEventListener('message', onFrame);
    tourInit();
    $('h-tor-hint').hidden = !torLike();
    $('h-setup').addEventListener('click', () => { $('h-nick').value = 'Guest-' + hex(rand(2)).toUpperCase(); view('h-create'); });
    $('h-setup-invite').addEventListener('click', () => { $('h-nick').value = 'Guest-' + hex(rand(2)).toUpperCase(); view('h-create'); });
    for (const b of document.querySelectorAll('.h-quick')) b.addEventListener('click', () => { document.body.classList.remove('in-vault'); $('frames').hidden = true; $('home').hidden = true; v.quick(); });
    $('h-create-form').addEventListener('submit', createVault);
    $('h-create-back').addEventListener('click', () => { if (v.temp) { if (v.hostVault) view('h-link-pass'); else if (confirm('Stop linking? The chats from your other device will not be kept on this device.')) endLink(null); return; } v.linkIn = null; view(v.invite ? 'h-welcome-invite' : 'h-welcome'); });
    $('h-unlock-form').addEventListener('submit', unlockPass);
    $('h-bio-btn').addEventListener('click', unlockBio);
    $('h-busy-retry').addEventListener('click', () => location.reload());
    $('h-new').addEventListener('click', showAdd);
    $('h-add-btn').addEventListener('click', showAdd);
    $('h-empty-show').addEventListener('click', showMyCode);
    $('h-empty-scan').addEventListener('click', () => { if (canScan()) scanContact(); else showAdd(); });
    $('h-code-btn').addEventListener('click', showMyCode);
    $('h-scan-btn').addEventListener('click', () => { if (canScan()) scanContact(); else showAdd(); });
    $('h-search').addEventListener('input', renderList);
    $('h-chips').addEventListener('click', (e) => {
      const c = e.target.closest('.chip');
      if (!c) return;
      v.filter = c.dataset.f;
      for (const x of $('h-chips').children) x.classList.toggle('on', x === c);
      renderList();
    });
    $('h-add-show').addEventListener('click', showMyCode);
    $('h-add-scan').addEventListener('click', scanContact);
    $('h-add-named').addEventListener('click', () => askName('new'));
    $('h-add-cancel').addEventListener('click', () => { stopScan(); view('h-list'); });
    $('h-lock-btn').addEventListener('click', () => lock(true));
    $('h-install').hidden = standalone();
    $('h-install-btn').addEventListener('click', install);
    $('h-settings-btn').addEventListener('click', () => { renderSettings(); renderDesk(); $('h-chpass-form').hidden = true; $('h-chpass-open').hidden = false; view('h-settings'); });
    $('h-settings-back').addEventListener('click', () => view('h-list'));
    $('h-chpass-open').addEventListener('click', () => { $('h-chpass-form').hidden = false; $('h-chpass-open').hidden = true; $('h-chpass-old').focus(); });
    $('h-chpass-form').addEventListener('submit', (e) => changePass(e).catch(() => toast('The passphrase was not changed.')));
    { const vm = document.querySelector('meta[name="tikho-version"]'); $('h-version').textContent = 'Tikho ' + (vm ? vm.content : ''); }
    $('h-support-btn').addEventListener('click', () => contactSupport().catch(() => toast('Could not open the support chat.')));
    $('h-desk-off').addEventListener('click', () => { delete v.profile.desk; saveProfile(); renderDesk(); });
    $('h-bio-enable').addEventListener('click', enableBio);
    $('h-push-enable').addEventListener('click', enablePush);
    $('h-push-disable').addEventListener('click', disablePush);
    $('h-wake-on').addEventListener('click', () => setWake(true));
    $('h-wake-off').addEventListener('click', () => setWake(false));
    $('h-bio-disable').addEventListener('click', disableBio);
    $('h-offer-yes').addEventListener('click', async () => { if (enableBio.busy) return; enableBio.busy = true; $('h-offer-yes').disabled = true; try { await enableBio(true); } finally { enableBio.busy = false; $('h-offer-yes').disabled = false; } });
    $('h-offer-no').addEventListener('click', () => { v.offerAt = 0; view('h-list'); });
    $('h-nick-form').addEventListener('submit', saveNick);
    const pickPic = () => { $('h-pic-file').value = ''; $('h-pic-file').click(); };
    $('h-prof-avatar').addEventListener('click', pickPic);
    $('h-pic-choose').addEventListener('click', pickPic);
    $('h-pic-file').addEventListener('change', async () => {
      const file = $('h-pic-file').files && $('h-pic-file').files[0];
      if (!file) return;
      try { await setMyPic(await makePic(file)); toast('Profile photo saved. Your contacts get it end-to-end encrypted.'); }
      catch { toast('This image could not be used. Try a JPEG or PNG.'); }
    });
    $('h-pic-remove').addEventListener('click', () => setMyPic(null).then(() => toast('Profile photo removed.')));
    $('h-set-nick').addEventListener('change', () => saveNick({ preventDefault() {} }));
    $('h-duress-set').addEventListener('click', () => { $('h-duress-form').hidden = false; renderDuress(); $('h-duress-1').focus(); });
    $('h-duress-form').addEventListener('submit', saveDuress);
    $('h-duress-off').addEventListener('click', () => { duressOff().catch(() => toast('Could not change it.')); });
    $('h-erase').addEventListener('click', () => { $('h-erase-confirm').hidden = false; $('h-erase').hidden = true; });
    $('h-erase-yes').addEventListener('click', eraseFromSettings);
    $('h-erase-retry').addEventListener('click', retryErase);
    $('h-forgot').addEventListener('click', () => { $('h-forgot-box').hidden = false; $('h-forgot').hidden = true; });
    // Zwei Schritte: erst erklären, dann ein zweites Tippen auf denselben Knopf.
    $('h-forgot-erase').addEventListener('click', () => {
      const b = $('h-forgot-erase');
      if (b.dataset.armed) { eraseFromSettings(); return; }
      b.dataset.armed = '1';
      b.textContent = 'Tap again: erase all chats on this device';
    });
    $('h-name-form').addEventListener('submit', submitName);
    $('h-name-cancel').addEventListener('click', cancelName);
    $('h-edit-form').addEventListener('submit', submitEdit);
    $('h-edit-keep').addEventListener('change', () => { $('h-edit-keep-hint').hidden = $('h-edit-keep').value !== '0'; });
    $('h-edit-cancel').addEventListener('click', () => view('h-list'));
    $('h-del-btn').addEventListener('click', () => { $('h-del-confirm').hidden = false; $('h-del-btn').hidden = true; });
    $('h-del-yes').addEventListener('click', deleteRoom);
    $('h-ring-open').addEventListener('click', () => { if (v.ringLid) openRoom(v.ringLid); });
    $('h-panic').addEventListener('click', panic);
    $('h-link-start').addEventListener('click', () => view('h-link-in'));
    $('h-link-in-btn').addEventListener('click', () => view('h-link-in'));
    $('h-link-in-back').addEventListener('click', () => { stopScan(); view(v.vk ? 'h-settings' : 'h-welcome'); });
    $('h-link-in-form').addEventListener('submit', submitLinkIn);
    $('h-link-pass-form').addEventListener('submit', submitLinkPass);
    $('h-reauth-form').addEventListener('submit', submitReauth);
    $('h-reauth-cancel').addEventListener('click', () => { if (typeof reauth.done === 'function') reauth.done(false); });
    $('h-link-pass-cancel').addEventListener('click', () => { if (confirm('Stop linking? The chats from your other device will not be kept on this device.')) endLink(null); });
    $('h-link-pass-new').addEventListener('click', () => { if (!v.temp) return; $('h-pass1').value = $('h-pass2').value = ''; view('h-create'); });
    $('h-link-scan').hidden = !canScan();
    $('h-link-noscan').hidden = canScan();
    $('h-link-scan').addEventListener('click', scanLink);
    $('h-link-out-btn').addEventListener('click', startLinkOut);
    $('h-link-out-cancel').addEventListener('click', () => endLink('Linking cancelled.'));
    $('h-link-run-cancel').addEventListener('click', () => endLink('Linking cancelled.'));
    $('h-link-code-form').addEventListener('submit', confirmLinkOut);
    $('h-back').addEventListener('click', () => { const b = BACK[v.view] && $(BACK[v.view]); if (b && !b.hidden) b.click(); });
    $('h-link-accept').addEventListener('click', () => {
      if (!v.link || v.link.mode !== 'guest' || v.link.accepted) return;
      v.link.accepted = true;
      $('h-link-offer').hidden = true;
      $('h-link-run-text').textContent = 'Receiving your chats end-to-end encrypted …';
      lv('run', 'flow', 'Receiving your chats');
      lvStep('run', 0, 1);
      v.link.iframe.contentWindow.postMessage({ type: 'link-accept' }, location.origin);
    });
    $('h-link-copy').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(v.link.code); $('h-link-copy').textContent = 'Copied ✓'; } catch { toast('Select the link and copy it.'); }
    });
    let lastEsc = 0;
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape' || $('home').hidden) return;
      const now = Date.now();
      if (now - lastEsc < 600) panic();
      lastEsc = now;
    });
  }

  // Universal Link, während die App schon läuft (iOS): Einladung oder Geräte-Verknüpfung übernehmen.
  async function incomingLink() {
    let frag = null;
    try { frag = (await window.Capacitor.nativePromise('CipherLink', 'take', {})).frag; } catch {}
    if (!frag) return;
    { let pend = false; try { pend = localStorage.getItem(ERASE_KEY) === '1'; } catch {} if (pend) { showEraseWait(); return; } } // Löschen noch offen: nichts Neues anlegen
    const l = parseLink('#' + frag);
    const inv = l ? null : parseInvite('#' + frag);
    if (!l && !inv) { toast('That link is not a valid Tikho invitation.'); return; }
    if (v.temp || v.link) { if (l) wipe(l.secret); if (inv && inv.secret) wipe(inv.secret); toast('Finish or cancel linking first, then open the link again.'); return; } // laufendes Verknüpfen nicht stören
    const open = v.vk && v.profile && !v.temp;
    if (l) {
      if (open) { toast('That link connects one of your own devices. Open it under «Link to my other device».'); wipe(l.secret); return; }
      if (!v.meta) { startFreshLink(l); return; }
      v.linkIn = l; toast('Unlock first, then the device is linked.'); return;
    }
    if (open) {
      try { if (await rejoin(inv)) return; await addAutoRoom(inv); } catch { toast('Could not join the chat.'); }
      return;
    }
    if (v.invite) wipe(v.invite.secret);
    v.invite = inv;
    if (!v.meta) view('h-welcome-invite'); else toast('Unlock to join the chat.');
  }
  if (NATIVE) window.addEventListener('tikholink', () => { incomingLink().catch(() => {}); });

  window.SXHome = Object.freeze({ boot });
})();
