'use strict';
// Tikho by SIERRASIX – Relay-Server.
// Der Server sieht nur Hashes von Beitritts-Token und Chiffretext. Er speichert keine Nachrichten,
// schreibt keine Logs über Verbindungen und kennt weder Schlüssel noch Namen. Räume aus einer
// Chat-Liste hält er als Hashes auf der Festplatte (siehe saveRooms).
//
// Umgebungsvariablen
//   PORT, HOST          Adresse (Standard 127.0.0.1:8787)
//   ALLOWED_ORIGINS     Kommagetrennte Liste, z. B. "https://cipher.example.ch,http://abc…xyz.onion".
//                       Gesetzt: nur diese Origins/Hosts werden bedient. Leer: Entwicklungsmodus
//                       (Origin muss zum Host passen).
//   MAX_CONNECTIONS     Gleichzeitige WebSockets insgesamt (Standard 1000)
//   MAX_PER_IP          Gleichzeitige WebSockets pro IP (Standard 20)
//   TRUST_PROXY         1 = Client-IP aus X-Real-IP lesen (nur wenn ein eigener Proxy davor steht)
//   SIGNUP_FILE         Datei für Gratis-Registrierungen (Standard ./data/signups.jsonl)
//   APP_HOST            Eigene Herkunft für den Messenger, z. B. app.tikho.app. Gesetzt:
//                       App nur dort, Website nur auf den übrigen Hosts, /app/ der Website leitet um.
//
// Wege: /            Landingpage (site/)
//       /produkt …     weitere Seiten aus site/ (ohne .html)
//       /app/          der Messenger (public/), mit APP_HOST nur auf dieser Herkunft
//       POST /api/signup  Registrierung für Neuigkeiten: speichert nur E-Mail, Zeit, Einwilligung

const http = require('http');
const fs = require('fs');
const { StringDecoder } = require('string_decoder');
const path = require('path');
const crypto = require('crypto');
const https = require('https');
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT) || 8787;
const HOST = process.env.HOST || '127.0.0.1';
const MAX_CONNECTIONS = Number(process.env.MAX_CONNECTIONS) || 1000;
const MAX_PER_IP = Number(process.env.MAX_PER_IP) || 20;
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
// Eigener Port nur für den Tor-Onion-Dienst. Dort zählt nie ein X-Real-IP-Kopf (den könnte jeder
// Tor-Besucher selbst setzen); alle Tor-Besucher teilen sich ein gemeinsames, grösseres Kontingent.
const ONION_PORT = Number(process.env.ONION_PORT) || 0;
const ONION_MAX_CONN = Number(process.env.ONION_MAX_CONN) || 300;
const ONION_ROOMS_HOUR = Number(process.env.ONION_ROOMS_HOUR) || 300;
const ONION_HOST = /^[a-z2-7]{56}\.onion$/.test(process.env.ONION_HOST || '') ? process.env.ONION_HOST : '';
const viaOnion = (req) => !!ONION_PORT && !!req.socket && req.socket.localPort === ONION_PORT;
const isOnionHost = (h) => /^[a-z2-7]{56}\.onion$/.test(String(h || ''));
const SIGNUP_FILE = process.env.SIGNUP_FILE || path.join(__dirname, 'data', 'signups.jsonl');
// Gespeicherte Räume (Chat-Liste): nur Hashes von Raum-Token und Zugangsschlüsseln, kein Inhalt.
const ROOMS_FILE = process.env.ROOMS_FILE || path.join(__dirname, 'data', 'rooms.json');
// Kurzzeit-Sicherung über einen Neustart (Deploy): offene Schnellräume und unbenutzte Einladungen.
// Nur Hashes und Ablaufzeiten, wird beim nächsten Start sofort gelesen und gelöscht.
const LIVE_FILE = path.join(path.dirname(ROOMS_FILE), 'live.json');
const LIVE_MAX_AGE_MS = 15 * 60 * 1000;
const MAX_PEERS_PER_ROOM = 16;
const MAX_PAYLOAD = 64 * 1024; // grösste legitime Nachricht ≈ 40 KB (8000 Zeichen Text)
const MAX_BUFFERED = 1024 * 1024; // langsamer Empfänger: über 1 MB Rückstau (samt der neuen Nachricht) wird er getrennt
const JOIN_TIMEOUT_MS = 5000;
const HEARTBEAT_MS = 15000;
const RATE_BURST = 60;
const RATE_PER_SEC = 15;

// Eigene Close-Codes, damit der Client dem Nutzer sagen kann, was los ist.
const CLOSE = { ROOM_FULL: 4001, RATE: 4002, BAD: 4003, SERVER_FULL: 4004, JOIN_TIMEOUT: 4005, SLOW: 4006, NOT_INVITED: 4007, REPLACED: 4008 };
const MAX_ROOMS_PER_IP_HOUR = 20; // Raum-Neuanlagen pro IP und Stunde
const MAX_TICKETS_PER_CONN = 3;
const TICKET_TTL_MS = 10 * 60 * 1000; // Einmal-Einladung: 10 Minuten gültig, genau ein Beitritt
const MAX_TICKETS_PER_ROOM = 16;
const MAX_CREDS_PER_ROOM = 64;
// Support-Eingang: anonyme, an den fest eingebauten Support-Schlüssel versiegelte Anfragen.
// Der Server sieht nur Geheimtext ohne Absender (keine Raum-Zuordnung, keine IP gespeichert).
// Abholen darf nur, wer das Abhol-Token des Support-Geräts kennt (hier nur dessen Hash).
const SUPPORT_FILE = path.join(path.dirname(ROOMS_FILE), 'support.json');
const SUPPORT_TTL_MS = 30 * 24 * 3600 * 1000;
const SUPPORT_MAX = 2000;
const SUPPORT_BOX_MAX = 4096;
const SUPPORT_PER_IP_HOUR = 6;
const SUPPORT_FETCH_HASH = /^[0-9a-f]{64}$/.test(process.env.SUPPORT_FETCH_HASH || '') ? process.env.SUPPORT_FETCH_HASH : '';
const MAX_GRANTS_PER_ROOM = 2;
// Postfächer für Geräte, die gerade nicht verbunden sind: nur Geheimtext, höchstens 24 h,
// beim Abholen (Quittung) gelöscht. Adresse = Hash eines Geheimnisses, das nur das Gerät kennt.
// Aufbewahrung je Umschlag, vom Absender gewählt (Tage 1, 7 oder 30), vom Server begrenzt:
// kleine Umschläge (Texte, Reaktionen, Anrufhinweise) bis 30 Tage, grosse (Dateien) bis 7 Tage.
const DAY_MS = 24 * 3600 * 1000;
const MBOX_TTL_MS = 30 * DAY_MS; // längste mögliche Aufbewahrung
const MBOX_DEFAULT_DAYS = 1; // ältere Clients ohne Angabe
const MBOX_SMALL = 24 * 1024; // ältere Clients ohne Angabe: ein volles Dateistück (~54 KB) gilt als gross
// Obergrenze für «klein», egal was der Client sagt: über dem längsten Text (8000 Zeichen, ≈ 45 KB), unter einem Dateistück.
const MBOX_SMALL_MAX = 48 * 1024;
const MBOX_BIG_DAYS = 7;
const MBOX_MAX_ITEMS = 1000;
const MBOX_MAX_BYTES = 12 * 1024 * 1024;
const MBOX_ROOM_BYTES = 40 * 1024 * 1024;
const MBOX_ROOM_BOXES = 64;
// Gesamtgrenze deutlich unter dem Speicherlimit des Dienstes (MemoryMax), denn Sichern und Laden brauchen Kopien.
// Ist sie erreicht, zahlt der Raum mit den meisten Bytes: seine ältesten Umschläge fallen zuerst weg.
const MBOX_TOTAL_BYTES = Number(process.env.MBOX_TOTAL_MB || 300) * 1024 * 1024;
const MBOX_BATCH_BYTES = 128 * 1024; // je Paket, deutlich unter MAX_BUFFERED
const ROOM_IDLE_MS = 24 * 60 * 60 * 1000; // leerer Raum behält Zugänge 24 h (Neuverbindung)
const KEPT_IDLE_MS = 180 * 24 * 60 * 60 * 1000; // gespeicherter Raum: 180 Tage ohne Nutzung
const MAX_ROOMS = Number(process.env.MAX_ROOMS) || 200000;
// Raum gilt als «bewährt», sobald sich zwei verschiedene Zugänge wirklich verbunden haben. Unbewährte gespeicherte
// Räume (nur angemeldete Hashes) verfallen nach 30 Tagen und dürfen bei voller Tabelle verdrängt werden.
const UNPROVEN_IDLE_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_ROOMS_PER_NET48_HOUR = 1000; // IPv6: zusätzlich je /48, gegen Angreifer mit vielen /64-Netzen
// Zusätzlich je Tag (auch für Tor), damit niemand die Raumtabelle über Tage hinweg billig füllt.
const MAX_ROOMS_PER_IP_DAY = 100;
const MAX_ROOMS_PER_NET48_DAY = 3000; // Mobilfunk-IPv6: viele Kunden teilen sich ein /48
const ONION_ROOMS_DAY = 10000; // alle Tor-Nutzer teilen sich dieses Kontingent
// Bewährte, gespeicherte Räume weichen bei voller Tabelle erst nach 60 Tagen ohne Nutzung: Sonst könnte jemand mit
// bewährten Räumen die Tabelle für 180 Tage sperren. Kürzer genutzte bewährte Chats bleiben immer.
const PROVEN_EVICT_IDLE_MS = 60 * 24 * 60 * 60 * 1000;
// Gesamtzahl der Zugangs-Hashes über alle Räume (Speicher: etwa 100 Byte je Hash). Darüber nimmt der Server
// keine weiteren an (neue Räume, Beitritte, Umzüge), bis wieder Platz ist.
const MAX_CREDS_TOTAL = Number(process.env.MAX_CREDS_TOTAL) || 1500000;
// Angemeldete Zugänge kosten Raum-Kontingent des Netzes: je 8 Hashes eine Raumanlage (Tag).
const CREDS_PER_ROOM_UNIT = 8;
let credTotal = 0;
// Verbindungen je IPv6-/48 (zusätzlich zur Grenze je /64), damit ein einzelnes Netz nicht alle Plätze belegt.
const MAX_PER_NET48 = Number(process.env.MAX_PER_NET48) || 150; // Mobilfunk: viele Kunden je /48; höchstens 15 % aller Plätze
// Postfach: höchstens so viele Bytes ablegen je Netz (IPv4-Adresse, IPv6-/48, Tor gemeinsam) und Stunde.
const MBOX_NET_BYTES_HOUR = 100 * 1024 * 1024; // eine Datei an mehrere Abwesende, CGNAT
const MBOX_ONION_BYTES_HOUR = 200 * 1024 * 1024;
// TURN-Relay für Anrufe (coturn, REST-Zugangsdaten): kurzlebig, nur für Raum-Teilnehmer.
const TURN_SECRET = process.env.TURN_SECRET || '';
const TURN_URLS = (process.env.TURN_URLS || '').split(',').map((u) => u.trim()).filter((u) => /^turns?:[^\s]+$/.test(u));
const TURN_TTL_S = 3600;
// Cloudflare-Relay: Die Server-IP taucht dann in keinem Anruf mehr auf. Zugangsdaten holt der Server
// pro Anfrage kurzlebig bei Cloudflare (Schlüssel nur in /etc/cipher/turn.env, nie im Code).
const CF_TURN_KEY_ID = /^[0-9a-f]{32}$/.test(process.env.CF_TURN_KEY_ID || '') ? process.env.CF_TURN_KEY_ID : '';
const CF_TURN_TOKEN = /^[A-Za-z0-9._-]{20,200}$/.test(process.env.CF_TURN_TOKEN || '') ? process.env.CF_TURN_TOKEN : '';
// Jede Anfrage bekommt eigene, kurzlebige Zugangsdaten (nicht mehr dieselben für alle): Wer sie weitergibt, gibt nur
// seine eigenen weiter. Obergrenzen je Stunde: je Netz (IPv4-Adresse, IPv6-/48; Tor zählt hier nicht, sonst sperrte
// ein Tor-Nutzer alle anderen), je Raum, und gesamt getrennt nach Topf: bewährte Räume, unbewährte, unbewährte über
// Tor. Wer unbewährte Räume anlegt und leert, trifft so keine bewährten Chats. Darüber: kein Relay (der Anruf kommt
// dann nicht zustande; direkte Verbindungen gibt es nie).
const TURN_NET_HOUR = Number(process.env.TURN_NET_HOUR) || 60;
const TURN_ROOM_HOUR = Number(process.env.TURN_ROOM_HOUR) || 30;
const TURN_POT_HOUR = {
  proven: Number(process.env.TURN_PROVEN_HOUR) || 20000,
  fresh: Number(process.env.TURN_FRESH_HOUR) || 3000,
  tor: Number(process.env.TURN_ONION_HOUR) || 1000,
};
const turnHits = new Map(); // Netz -> Zeitpunkte (nur Arbeitsspeicher, max. 1 h)
const turnPots = { proven: [], fresh: [], tor: [] };
let turnBusy = 0; // gleichzeitige Anfragen an Cloudflare
function turnNet(ip) {
  ip = String(ip || '');
  if (ip === 'tor') return 'tor';
  if (ip.includes(':') && !ip.startsWith('::ffff:')) return prefix64(ip).split(':').slice(0, 3).join(':') + '::/48';
  return ip;
}
function turnAllowed(ip, now, room) {
  const k = turnNet(ip);
  const fresh1h = (a) => (a || []).filter((t) => now - t < 3600000);
  const pot = room && room.proven ? 'proven' : k === 'tor' ? 'tor' : 'fresh';
  turnPots[pot] = fresh1h(turnPots[pot]);
  const hits = k === 'tor' ? [] : fresh1h(turnHits.get(k));
  const rh = room ? fresh1h(room.turnHits) : [];
  if (room) room.turnHits = rh;
  if (k !== 'tor') { if (hits.length) turnHits.set(k, hits); else turnHits.delete(k); }
  if (turnBusy >= 20 || turnPots[pot].length >= TURN_POT_HOUR[pot] || hits.length >= TURN_NET_HOUR || rh.length >= TURN_ROOM_HOUR) return false;
  if (k !== 'tor') { hits.push(now); turnHits.set(k, hits); }
  rh.push(now); turnPots[pot].push(now);
  return true;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of turnHits) if (!v.some((t) => now - t < 3600000)) turnHits.delete(k); }, 600000).unref();
const TURN_URL_RE = /^turns?:turn\.cloudflare\.com:(3478|443|80|5349)(\?transport=(udp|tcp))?$/;
// Relay nur für Räume, die bewährt sind oder in denen gerade zwei verschiedene Zugänge verbunden sind (ein Anruf
// braucht ohnehin zwei): So bekommen auch zwei Personen im selben WLAN oder hinter CGNAT das Relay.
function turnOk(room) {
  if (!room) return false;
  if (room.proven) return true;
  const c = new Set();
  for (const p of room.peers.values()) { if (p.credH) c.add(p.credH); if (c.size >= 2) return true; }
  return false;
}
function cfTurn() {
  return new Promise((resolve) => {
    const body = JSON.stringify({ ttl: TURN_TTL_S });
    const req = https.request({
      host: 'rtc.live.cloudflare.com', path: '/v1/turn/keys/' + CF_TURN_KEY_ID + '/credentials/generate-ice-servers',
      method: 'POST', timeout: 5000,
      headers: { Authorization: 'Bearer ' + CF_TURN_TOKEN, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
    }, (res) => {
      const chunks = []; let size = 0;
      res.on('error', () => resolve(null)); // auch bei Abbruch wegen Grösse eine Antwort
      res.on('data', (c) => { size += c.length; if (size > 16384) { req.destroy(); resolve(null); } else chunks.push(c); });
      res.on('end', () => {
        if (res.statusCode < 200 || res.statusCode >= 300) { console.warn('Cloudflare-TURN: ' + res.statusCode); return resolve(null); }
        try {
          const d = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          const list = Array.isArray(d.iceServers) ? d.iceServers : [d.iceServers];
          for (const e of list) {
            if (!e || typeof e.username !== 'string' || typeof e.credential !== 'string') continue;
            const urls = (Array.isArray(e.urls) ? e.urls : [e.urls]).filter((u) => typeof u === 'string' && TURN_URL_RE.test(u));
            if (urls.length && e.username.length < 512 && e.credential.length < 512) return resolve({ urls, username: e.username, credential: e.credential });
          }
        } catch {}
        resolve(null);
      });
    });
    req.on('timeout', () => req.destroy());
    req.on('error', (err) => { console.warn('Cloudflare-TURN nicht erreichbar: ' + (err && err.code)); resolve(null); });
    req.end(body);
  });
}

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',').map((s) => s.trim().replace(/\/+$/, '')).filter(Boolean);
// Herkunft der nativen iOS-App (Code fest eingebaut). Nur für den WebSocket auf APP_HOST zugelassen,
// nie als Host: z. B. "capacitor://localhost".
const NATIVE_ORIGINS = (process.env.NATIVE_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
const ALLOWED_HOSTS = new Set(ALLOWED_ORIGINS.map((o) => { try { return new URL(o).host; } catch { return null; } }).filter(Boolean));

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

function securityHeaders(host, isApp) {
  // connect-src ausdrücklich mit wss://, weil ältere Safari-Versionen 'self' nicht auf WebSockets anwenden.
  const connect = ["'self'"];
  if (host) connect.push('wss://' + host);
  // .onion läuft über http: (Tor verschlüsselt und authentisiert selbst), also ws:// erlauben.
  if (host && /^[a-z2-7]{56}\.onion$/.test(host)) connect.push('ws://' + host);
  return {
    'Content-Security-Policy': [
      "default-src 'none'",
      "script-src 'self'",
      "style-src 'self'",
      "font-src 'self'",
      "img-src 'self' blob:", // blob: nur für empfangene, geprüfte Bilder im Chat
      "media-src blob:", // empfangene, geprüfte Sprachnachrichten
      'connect-src ' + connect.join(' '),
      "base-uri 'none'",
      "form-action 'none'",
      // Die App bettet gespeicherte Räume als eigene Seiten ein (je Raum ein Rahmen derselben Herkunft).
      isApp ? "frame-src 'self'" : "frame-src 'none'",
      isApp ? "frame-ancestors 'self'" : "frame-ancestors 'none'",
      "manifest-src 'self'",
      // Nur der Benachrichtigungs-Worker der App (/app/sw.js, ohne fetch-Handler).
      isApp ? "worker-src 'self'" : "worker-src 'none'",
    ].join('; '),
    // HSTS setzt der Reverse Proxy (nur für die HTTPS-Domain, nicht für .onion).
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': isApp ? 'SAMEORIGIN' : 'DENY',
    'Referrer-Policy': 'no-referrer',
    // Kamera und Mikrofon nur in der App (verschlüsselte Anrufe), nirgends sonst.
    'Permissions-Policy': (isApp ? 'camera=(self), microphone=(self)' : 'camera=(), microphone=()') + ', geolocation=(), payment=(), usb=(), interest-cohort=(), browsing-topics=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'require-corp',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cache-Control': 'no-store',
    ...(isApp ? { 'X-Robots-Tag': 'noindex, nofollow' } : {}),
    'Strict-Transport-Security': 'max-age=31536000',
  };
}

// Alte Adressen, die nur noch dauerhaft umleiten: "alt=neu,alt2=neu2" (z. B. cipher.sierrasix.com=tikho.app).
const MOVED_HOSTS = new Map((process.env.MOVED_HOSTS || '').split(',').map((p) => p.trim().toLowerCase().split('='))
  .filter((p) => p.length === 2 && /^[a-z0-9.-]+$/.test(p[0]) && /^[a-z0-9.-]+$/.test(p[1])));
// Universal Links: die iOS-App (Team-ID.Bundle-ID) öffnet Einladungen unter /app/ selbst.
const IOS_APP_ID = /^[A-Z0-9]{10}\.[a-z0-9.-]+$/.test(process.env.IOS_APP_ID || '') ? process.env.IOS_APP_ID : '';
// Ziel des App-Store-Knopfs der Website (/ios): erst TestFlight, nach der Freigabe der App-Store-Eintrag.
const IOS_URL = /^https:\/\/(apps\.apple\.com|testflight\.apple\.com)\/[A-Za-z0-9\/._-]+$/.test(process.env.IOS_URL || '') ? process.env.IOS_URL : '';
const AASA = IOS_APP_ID ? JSON.stringify({ applinks: { details: [{ appIDs: [IOS_APP_ID], components: [{ '/': '/app/*' }, { '/': '/app' }] }] } }) : '';

function hostAllowed(host) {
  if (!host) return false;
  if (MOVED_HOSTS.has(String(host).toLowerCase())) return true;
  if (ALLOWED_HOSTS.size) return ALLOWED_HOSTS.has(host);
  return true; // Entwicklungsmodus
}

// Alle Dateien beim Start einlesen: keine Pfad-Auflösung zur Laufzeit.
// Mit APP_HOST getrennt: Messenger und Website teilen sich keine Herkunft (Origin) mehr, damit
// eine Schwäche der Website nie an den Tresor der Chat-Liste herankommt.
const APP_HOST = (process.env.APP_HOST || '').trim().toLowerCase();
function load(files, dir, prefix) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'shots') continue; // Prüf-Ordner nie ausliefern
    const full = path.join(dir, entry.name);
    const url = prefix + '/' + entry.name;
    if (entry.isDirectory()) load(files, full, url);
    else if (TYPES[path.extname(entry.name)]) {
      files.set(url, { type: TYPES[path.extname(entry.name)], body: fs.readFileSync(full) });
    }
  }
}
const appFiles = new Map();
load(appFiles, path.join(__dirname, 'public'), '');
// Der Messenger liegt unter /app/.
appFiles.set('/app/', appFiles.get('/index.html'));
appFiles.delete('/index.html');
const siteFiles = new Map();
for (const [url, f] of appFiles) if (url.startsWith('/fonts/') || url.startsWith('/brand/')) siteFiles.set(url, f);
load(siteFiles, path.join(__dirname, 'site'), '');
for (const [url, f] of [...siteFiles]) {
  if (url.endsWith('.html') && url !== '/index.html') siteFiles.set(url.slice(0, -5), f); // /produkt
}
if (siteFiles.has('/index.html')) siteFiles.set('/', siteFiles.get('/index.html'));
// Ohne APP_HOST (Entwicklung, .onion): alles auf einer Herkunft wie bisher.
const allFiles = new Map([...siteFiles, ...appFiles]);
const isAppHost = (host) => !!APP_HOST && String(host || '').toLowerCase() === APP_HOST;

const server = http.createServer((req, res) => {
  const host = req.headers.host;
  if (!hostAllowed(host) || (ONION_PORT && viaOnion(req) !== isOnionHost(host))) { // schützt vor DNS-Rebinding
    res.writeHead(421, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end();
  }
  const moved = MOVED_HOSTS.get(String(host).toLowerCase());
  if (moved) { // Pfad mitnehmen; das #Fragment einer Einladung behält der Browser selbst
    const to = (req.url || '/').startsWith('/') ? req.url : '/';
    res.writeHead(301, { Location: 'https://' + moved + to, 'Cache-Control': 'max-age=86400', 'Content-Length': '0' });
    return res.end();
  }
  let pathname;
  try { pathname = new URL(req.url, 'http://localhost').pathname; } catch { pathname = '/'; }
  const appHost = isAppHost(host);
  if (pathname === '/.well-known/apple-app-site-association' && AASA && appHost && (req.method === 'GET' || req.method === 'HEAD')) {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=3600', 'X-Content-Type-Options': 'nosniff' });
    return res.end(req.method === 'HEAD' ? undefined : AASA);
  }
  const split = !!APP_HOST && !String(host || '').endsWith('.onion');
  const headers = securityHeaders(host, split ? appHost : pathname.startsWith('/app'));
  // Tor Browser bietet damit von selbst die .onion-Fassung an (dort liegen Website und App auf einer Herkunft).
  if (ONION_HOST && !viaOnion(req)) headers['Onion-Location'] = 'http://' + ONION_HOST + (pathname.startsWith('/app') || appHost ? '/app/' : pathname);
  if (pathname === '/api/signup' && !appHost) return signup(req, res, headers);
  if (pathname === '/ios' && !appHost) {
    res.writeHead(302, { ...headers, Location: IOS_URL || (APP_HOST ? 'https://' + APP_HOST + '/app/' : '/app/') });
    return res.end();
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, headers);
    return res.end();
  }
  // Alte Links auf die Website-Herkunft (auch Einladungen: das #Fragment behält der Browser
  // bei der Umleitung) gehen zur App-Herkunft.
  if (split && !appHost && (pathname === '/app' || pathname.startsWith('/app/'))) {
    res.writeHead(301, { ...headers, Location: 'https://' + APP_HOST + '/app/' });
    return res.end();
  }
  if (pathname === '/app/push.json' && (appHost || !split) && VAPID) {
    res.writeHead(200, { ...headers, 'Content-Type': 'application/json' });
    return res.end(req.method === 'HEAD' ? undefined : JSON.stringify({ k: VAPID.pub }));
  }
  if (pathname === '/app' || (appHost && pathname === '/')) {
    res.writeHead(301, { ...headers, Location: '/app/' });
    return res.end();
  }
  const file = (split ? (appHost ? appFiles : siteFiles) : allFiles).get(pathname);
  if (!file) {
    res.writeHead(404, { ...headers, 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Nicht gefunden');
  }
  res.writeHead(200, { ...headers, 'Content-Type': file.type, 'Content-Length': file.body.length });
  res.end(req.method === 'HEAD' ? undefined : file.body);
});
// ---------- Gratis-Registrierung ----------
// Speichert nur E-Mail, Zeitpunkt und Einwilligung; keine IP, kein Tracking.
// Antwortet bei bereits registrierter Adresse genauso wie bei neuer (keine Abfrage möglich, wer registriert ist).
const EMAIL_RE = /^[^\s@<>()\[\],;:"\\]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const signedUp = new Set();
const SIGNUP_MAX = 100000; // Obergrenze für Datei und Speicher
try {
  for (const line of fs.readFileSync(SIGNUP_FILE, 'utf8').split('\n')) {
    if (line) try { signedUp.add(JSON.parse(line).email); } catch {}
  }
} catch {}
const signupHits = new Map(); // IP → [Zeitpunkte], nur im Speicher, 1 h
setInterval(() => signupHits.clear(), 3600000).unref();
function clientIp(req) {
  if (viaOnion(req)) return 'tor';
  if (TRUST_PROXY && isLoopback(req.socket.remoteAddress || '')) {
    const v = String(req.headers['x-real-ip'] || '').trim();
    if (v && v.length < 64) return v;
  }
  return req.socket.remoteAddress || '';
}
function signup(req, res, headers) {
  const json = (code, obj) => {
    res.writeHead(code, { ...headers, 'Content-Type': 'application/json; charset=utf-8' });
    res.end(obj ? JSON.stringify(obj) : undefined);
  };
  if (req.method !== 'POST') return json(405, { error: 'method' });
  const origin = (req.headers.origin || '').replace(/\/+$/, '');
  const originOk = ALLOWED_ORIGINS.length ? ALLOWED_ORIGINS.includes(origin)
    : (() => { try { return new URL(origin).host === req.headers.host; } catch { return false; } })();
  if (!originOk) return json(403, { error: 'origin' });
  if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(415, { error: 'type' });
  const rip = String(clientIp(req) || ''); const ip = rip.includes(':') && !rip.startsWith('::ffff:') ? prefix64(rip) : rip; // IPv6: pro /64
  const now = Date.now();
  const hits = (signupHits.get(ip) || []).filter((t) => now - t < 3600000);
  if (hits.length >= 10) return json(429, { error: 'rate' });
  // Zusätzlich je IPv6-/48 (sonst wechselt ein Angreifer einfach das /64) und eine Obergrenze für die Liste.
  const n48 = netOf(ip);
  const hits48 = n48 !== ip ? (signupHits.get(n48) || []).filter((t) => now - t < 3600000) : null;
  if (hits48 && hits48.length >= 30) return json(429, { error: 'rate' });
  if (signedUp.size >= SIGNUP_MAX) return json(503, { error: 'full' });
  hits.push(now);
  signupHits.set(ip, hits);
  if (hits48) { hits48.push(now); signupHits.set(n48, hits48); }
  let size = 0;
  const chunks = [];
  req.on('data', (c) => {
    size += c.length;
    if (size > 2048) { json(413, { error: 'size' }); req.destroy(); return; }
    chunks.push(c);
  });
  req.on('end', () => {
    if (res.writableEnded) return;
    let d;
    try { d = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return json(400, { error: 'json' }); }
    if (!d || typeof d !== 'object' || Array.isArray(d)) return json(400, { error: 'json' });
    if (typeof d.website === 'string' && d.website !== '') return json(200, { ok: true }); // verstecktes Feld gefüllt: automatisch ausgefüllt, so tun als ob
    if (d.consent !== true) return json(400, { error: 'consent' });
    const email = typeof d.email === 'string' ? d.email.trim().toLowerCase() : '';
    if (email.length > 254 || !EMAIL_RE.test(email)) return json(400, { error: 'email' });
    if (signedUp.has(email)) return json(200, { ok: true });
    const line = JSON.stringify({ email, ts: new Date().toISOString(), consent: 'news-v1' }) + '\n';
    fs.mkdir(path.dirname(SIGNUP_FILE), { recursive: true, mode: 0o700 }, () => {
      fs.appendFile(SIGNUP_FILE, line, { mode: 0o600 }, (err) => {
        if (err) return json(500, { error: 'store' });
        signedUp.add(email);
        json(200, { ok: true });
      });
    });
  });
  req.on('error', () => {});
}

server.headersTimeout = 10000;
server.requestTimeout = 15000;
server.keepAliveTimeout = 5000;

const ipCount = new Map();
// IPv6: alle Grenzen pro /64-Netz, sonst wechselt ein Angreifer einfach die Adresse im eigenen Netz.
// Netz für Grenzen über viele Adressen: IPv6 je /48, IPv4 je Adresse, Tor gemeinsam.
function netOf(ip) { ip = String(ip || ''); return ip.endsWith('::/64') ? ip.split(':').slice(0, 3).join(':') + '::/48' : ip; }
const netCount = new Map();
function remoteIp(req) { const ip = clientIp(req); return ip.includes(':') && !ip.startsWith('::ffff:') && !isLoopback(ip) ? prefix64(ip) : ip; }
function isLoopback(ip) { return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1'; }

const wss = new WebSocketServer({
  server,
  path: '/ws',
  maxPayload: MAX_PAYLOAD,
  perMessageDeflate: false, // keine Kompression: kein Längen-Seitenkanal
  verifyClient: ({ req }, done) => {
    const origin = (req.headers.origin || '').replace(/\/+$/, '');
    let ok = false;
    if (ALLOWED_ORIGINS.length) {
      ok = ALLOWED_ORIGINS.includes(origin) && hostAllowed(req.headers.host) && !MOVED_HOSTS.has(String(req.headers.host || '').toLowerCase());
      // Mit eigener App-Herkunft: WebSockets nur für die App (die Website braucht keine).
      if (ok && APP_HOST && !String(req.headers.host || '').endsWith('.onion')) ok = isAppHost(req.headers.host) && origin === 'https://' + APP_HOST;
    } else { // Entwicklungsmodus: nur dieselbe Herkunft
      try { ok = !!origin && new URL(origin).host === req.headers.host; } catch { ok = false; }
    }
    if (!ok && NATIVE_ORIGINS.includes(origin) && isAppHost(req.headers.host) && !viaOnion(req)) ok = true;
    if (ONION_PORT && viaOnion(req) !== isOnionHost(req.headers.host)) ok = false;
    if (!ok) return done(false, 403);
    if (wss.clients.size >= MAX_CONNECTIONS) return done(false, 503);
    const ip = remoteIp(req);
    if (!(isLoopback(ip) && !TRUST_PROXY) && (ipCount.get(ip) || 0) >= (ip === 'tor' ? ONION_MAX_CONN : MAX_PER_IP)) return done(false, 429);
    if (ip.endsWith('::/64') && (netCount.get(netOf(ip)) || 0) >= MAX_PER_NET48) return done(false, 429);
    done(true);
  },
});

// Raum: verbundene Teilnehmer, Hashes der Zugangsschlüssel (cred) und offene Einmal-Tickets.
// Alles nur im Arbeitsspeicher; der Server kennt weder Geheimnis noch Klartext.
/** @type {Map<string, {peers: Map<string, import('ws').WebSocket>, creds: Set<string>, tickets: Map<string, number>, idleSince: number}>} */
const rooms = new Map();
const HEX64 = /^[0-9a-f]{64}$/;
const hashOf = (label, v) => crypto.createHash('sha256').update(label + '|' + v).digest('hex');
let mboxTotal = 0;

// ---------- Push ohne Inhalt (Web Push, VAPID) ----------
// Bekommt ein Postfach etwas und ist sein Gerät nicht verbunden, schickt der Server einen LEEREN
// Push an den Push-Dienst des Geräts (Apple oder Google). Kein Inhalt, kein Absender,
// kein Chat-Name. Nur an diese Dienste (keine beliebigen Adressen: Schutz vor SSRF), höchstens
// einer pro Gerät alle 30 s. Die Adresse liegt nur im Arbeitsspeicher (und kurz bei Neustarts).
const PUSH_HOST = /^(?:web\.push\.apple\.com|[a-z0-9-]+\.push\.apple\.com|fcm\.googleapis\.com)$/;
const PUSH_TTL_MS = 30 * 864e5;
const PUSH_GAP_MS = 30000;
const VOIP_RE = /^[0-9a-f]{64,200}$/;
const VAPID_SUB = process.env.VAPID_SUBJECT || 'https://tikho.app';
const VAPID = (() => {
  const file = process.env.VAPID_FILE || path.join(path.dirname(ROOMS_FILE), 'vapid.json');
  try {
    let pem;
    try { pem = JSON.parse(fs.readFileSync(file, 'utf8')).key; } catch {
      pem = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      fs.writeFileSync(file, JSON.stringify({ key: pem }), { mode: 0o600 });
    }
    const key = crypto.createPrivateKey(pem);
    const jwk = crypto.createPublicKey(key).export({ format: 'jwk' });
    const pub = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]).toString('base64url');
    return { key, pub, jwt: new Map() };
  } catch (err) { console.error('Push nicht verfügbar:', err && err.code); return null; }
})();
function cleanEndpoint(ep) {
  if (typeof ep !== 'string' || ep.length > 1024) return null;
  let u;
  try { u = new URL(ep); } catch { return null; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port || !PUSH_HOST.test(u.hostname)) return null;
  return u.href;
}
function vapidAuth(aud) {
  const now = Math.floor(Date.now() / 1000);
  const c = VAPID.jwt.get(aud);
  if (c && c.exp - now > 3600) return c.h;
  const exp = now + 12 * 3600;
  const part = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const data = part({ typ: 'JWT', alg: 'ES256' }) + '.' + part({ aud, exp, sub: VAPID_SUB });
  const sig = crypto.sign('sha256', Buffer.from(data), { key: VAPID.key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  const h = 'vapid t=' + data + '.' + sig + ', k=' + VAPID.pub;
  if (VAPID.jwt.size > 16) VAPID.jwt.clear();
  VAPID.jwt.set(aud, { h, exp });
  return h;
}
const pushLast = new Map(); // Endpunkt -> letzter Push (gegen Flut; wird regelmässig geleert)
function pushTo(room, addr) {
  if (alertTo(room, addr)) return;
  const sub = room.push && room.push.get(addr);
  if (!VAPID || !sub) return;
  const now = Date.now();
  if (now - (pushLast.get(sub.ep) || 0) < PUSH_GAP_MS) return;
  pushLast.set(sub.ep, now);
  const u = new URL(sub.ep);
  const req = https.request(u, {
    method: 'POST',
    timeout: 10000,
    headers: { TTL: '86400', Urgency: 'high', Authorization: vapidAuth(u.origin), 'Content-Length': '0' },
  }, (res) => {
    res.resume();
    if (res.statusCode >= 400) console.warn('Push abgelehnt: ' + res.statusCode + ' ' + u.hostname);
    else if (process.env.NODE_ENV !== 'production') console.log('Push gesendet: ' + res.statusCode + ' ' + u.hostname);
    // Abgemeldet oder abgelaufen: vergessen
    if (res.statusCode === 404 || res.statusCode === 410) { for (const r of rooms.values()) if (r.push) for (const [a, s] of r.push) if (s.ep === sub.ep) r.push.delete(a); }
  });
  req.on('timeout', () => req.destroy());
  req.on('error', (err) => console.warn('Push nicht erreichbar: ' + u.hostname + ' ' + (err && err.code)));
  req.end();
}
setInterval(() => { const now = Date.now(); for (const [ep, t] of pushLast) if (now - t > PUSH_GAP_MS) pushLast.delete(ep); for (const [t, h] of voipRate) if (!h.length || now - h[h.length - 1][0] > 60000) voipRate.delete(t); }, 60000).unref();
// ---------- Anruf-Wecken für die iOS-App (VoIP-Push über Apple, CallKit) ----------
// Nur für Anrufe: legt jemand einen als Anruf markierten Umschlag für ein abwesendes Gerät ab,
// schickt der Server einen VoIP-Push an Apple. Inhalt: nichts ausser "Anruf" – kein Name, kein
// Chat, kein Absender. Die App zeigt dann die iOS-Anrufanzeige. Braucht einen APNs-Schlüssel
// (APNS_KEY_FILE, APNS_KEY_ID, APNS_TEAM_ID); fehlt er, ist die Funktion einfach aus.
const http2 = require('http2');
const APNS_BUNDLE = process.env.APNS_BUNDLE || 'app.tikho.ios';
// Frühere Kennung der App (Testgeräte bis zur Neuinstallation). Push-Adressen ohne Angabe gehören zu ihr.
const APNS_LEGACY = 'com.sierrasix.cipher';
const topicOf = (s) => (s && s.nb ? APNS_BUNDLE : APNS_LEGACY);
const APNS = (() => {
  const file = process.env.APNS_KEY_FILE || path.join(path.dirname(ROOMS_FILE), 'apns.p8');
  const kid = process.env.APNS_KEY_ID, team = process.env.APNS_TEAM_ID;
  if (!kid || !team || !/^[A-Z0-9]{10}$/.test(kid) || !/^[A-Z0-9]{10}$/.test(team)) return null;
  try { return { key: crypto.createPrivateKey(fs.readFileSync(file, 'utf8')), kid, team, jwt: null, conns: new Map() }; }
  catch (err) { console.error('VoIP-Push nicht verfügbar:', err && err.code); return null; }
})();
function apnsJwt() {
  const now = Math.floor(Date.now() / 1000);
  if (APNS.jwt && now - APNS.jwt.iat < 40 * 60) return APNS.jwt.t; // Apple: 20–60 min wiederverwenden
  const part = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const data = part({ alg: 'ES256', kid: APNS.kid }) + '.' + part({ iss: APNS.team, iat: now });
  const sig = crypto.sign('sha256', Buffer.from(data), { key: APNS.key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  APNS.jwt = { t: data + '.' + sig, iat: now };
  return APNS.jwt.t;
}
function apnsConn(dev) {
  const host = process.env.APNS_HOST || (dev ? 'https://api.sandbox.push.apple.com' : 'https://api.push.apple.com'); // APNS_HOST nur für lokale Tests
  let c = APNS.conns.get(host);
  if (c && !c.closed && !c.destroyed) return c;
  c = http2.connect(host);
  c.on('error', (err) => console.warn('APNs nicht erreichbar: ' + (err && err.code)));
  c.on('goaway', () => c.close());
  c.setTimeout(10 * 60 * 1000, () => c.close());
  APNS.conns.set(host, c);
  return c;
}
// Meldung «New message» an die iOS-App: kein Name, kein Chat, kein Inhalt.
function alertTo(room, addr) {
  const a = room.apn && room.apn.get(addr);
  if (!APNS || !a) return false;
  return apnsSend(a, 'alert', topicOf(a), '{"aps":{"alert":{"title":"Tikho","body":"New message"},"sound":"default","badge":1}}', PUSH_GAP_MS, 'apn');
}
const voipRate = new Map(); // VoIP-Token -> [Zeitpunkt, Raum] der letzten Weckrufe (eine Minute)
function voipTo(room, addr, w) {
  const v = room.voip && room.voip.get(addr);
  if (!APNS || !v) return false;
  // w: zufällige Kennung des Anrufs (vom Anrufer, je Anruf neu); verbindet die Anrufanzeige mit genau diesem Anruf.
  // Abstand je Gerät UND Raum: ein Kontakt in einem anderen Chat kann so keine Weckrufe anderer unterdrücken.
  if (!room.pid) room.pid = crypto.randomBytes(8).toString('hex');
  // Zusätzlich je Gerät über alle Chats: höchstens 4 Weckrufe pro Minute, sonst nur eine gewöhnliche Meldung.
  // Der erste Weckruf aus einem Chat, der in dieser Minute noch keinen hatte, geht bis 12 trotzdem durch:
  // So kann ein Kontakt, der alle 15 s weckt, die Anrufe aus anderen Chats nicht verdrängen.
  const now = Date.now();
  const hist = (voipRate.get(v.t) || []).filter((x) => now - x[0] < 60000);
  const fresh = !hist.some((x) => x[1] === room.pid);
  if (hist.length >= (fresh ? 12 : 4)) return false;
  const ok = apnsSend(v, 'voip', topicOf(v) + '.voip', '{"aps":{},"c":1' + (w ? ',"w":"' + w + '"' : '') + '}', 15000, 'voip', v.t + '|' + room.pid);
  if (ok === 'gap') return false; // gedrosselt: nichts gesendet, also auch keine Kennung merken
  hist.push([now, room.pid]);
  voipRate.set(v.t, hist);
  if (ok && w) {
    // Mehrere Anrufe an dieselbe Adresse kurz hintereinander: Jeder lässt sich mit seiner eigenen Kennung abbrechen.
    if (!room.rang) room.rang = new Map();
    const l = (room.rang.get(addr) || []).filter((x) => now - x.at <= 90000).slice(-3);
    l.push({ at: now, w });
    room.rang.set(addr, l);
  }
  return ok;
}
// Anrufer hat aufgelegt, bevor angenommen wurde: die Anrufanzeige auf dem geweckten Gerät beenden.
// Nur kurz nach einem Weckruf an genau diese Adresse, sonst lässt sich niemand damit belästigen.
function voipCancel(room, addr, w) {
  const v = room.voip && room.voip.get(addr);
  const l = room.rang && room.rang.get(addr);
  const at = l && l.find((x) => x.w === w && Date.now() - x.at <= 90000);
  if (!APNS || !v || !at) return false;
  const rest = l.filter((x) => x !== at && Date.now() - x.at <= 90000);
  if (rest.length) room.rang.set(addr, rest); else room.rang.delete(addr);
  // Abbruch nennt die Kennung des Anrufs: das Gerät beendet nur genau diesen Anruf, keinen anderen.
  return apnsSend({ t: v.t, dev: v.dev }, 'voip', topicOf(v) + '.voip', '{"aps":{},"x":1,"w":"' + at.w + '"}', 0, 'voip');
}
function apnsSend(v, type, topic, body, gap, field, key) {
  const now = Date.now();
  const k = key || v.t;
  if (now - (pushLast.get(k) || 0) < gap) return 'gap'; // gegen Flut: höchstens einer je Gerät (bzw. Gerät und Raum) und Abstand
  pushLast.set(k, now);
  let req;
  try {
    req = apnsConn(v.dev).request({
      ':method': 'POST', ':path': '/3/device/' + v.t,
      authorization: 'bearer ' + apnsJwt(), 'apns-topic': topic, 'apns-push-type': type,
      'apns-priority': '10', 'apns-expiration': String(Math.floor(now / 1000) + (type === 'voip' ? 60 : 86400)), 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)),
    });
  } catch (err) { console.warn('VoIP-Push fehlgeschlagen: ' + (err && err.code)); return false; }
  req.setTimeout(10000, () => req.close());
  req.on('response', (h) => {
    const st = h[':status'];
    if (st >= 400) console.warn('APNs-Push (' + type + ') abgelehnt: ' + st);
    else if (process.env.NODE_ENV !== 'production') console.log('APNs-Push (' + type + ') gesendet: ' + st);
    if (st === 400 || st === 410) { for (const r of rooms.values()) if (r[field]) for (const [a, x] of r[field]) if (x.t === v.t) r[field].delete(a); }
  });
  req.on('error', () => {});
  req.resume();
  req.end(body);
  return true;
}
function keepDays(days, n, big) {
  const d = [1, 7, 30].includes(days) ? days : MBOX_DEFAULT_DAYS;
  // Neue Clients sagen, ob es eine Datei ist (big true/false); bei älteren entscheidet die Grösse.
  // Gross ist, was der Client so meldet ODER was die Grösse sagt: ein Umschlag in Dateigrösse bleibt nie länger als eine Datei.
  const isBig = big === true || n > (big === false ? MBOX_SMALL_MAX : MBOX_SMALL);
  return isBig ? Math.min(d, MBOX_BIG_DAYS) : d;
}
function expireMbox(room, now) {
  if (!room.mbox) return;
  for (const [addr, q] of room.mbox) {
    if (q.some((it) => it.x <= now)) {
      for (let i = q.length - 1; i >= 0; i--) if (q[i].x <= now) { const it = q[i]; q.bytes -= it.n; room.mboxBytes -= it.n; mboxTotal -= it.n; q.splice(i, 1); }
      boxesDirty();
    }
    if (!q.length) room.mbox.delete(addr);
  }
}
// Gesamtgrenze erreicht: Platz schaffen beim Raum mit den meisten Bytes (ältester Umschlag zuerst), auch wenn
// das der ablegende Raum selbst ist. So werden zuerst die grössten Verbraucher kleiner; ein kleiner Chat verliert
// erst etwas, wenn alle Räume etwa gleich viel belegen. Gesucht wird nur unter Räumen mit Postfach-Inhalt.
const mboxRooms = new Set();
const mboxNet = new Map(); // Netz -> [Bytes, Stundenbeginn]
function makeMboxRoom(n, own) {
  let big = null;
  const pick = () => {
    big = null;
    for (const r of mboxRooms) {
      if (!r.mboxBytes || !r.mbox || !r.mbox.size) { mboxRooms.delete(r); continue; }
      if (!big || r.mboxBytes > big.mboxBytes) big = r;
    }
  };
  pick();
  let guard = 0;
  while (mboxTotal + n > MBOX_TOTAL_BYTES && big && guard++ < 5000) {
    let oldest = null;
    for (const [addr, q] of big.mbox) if (q.length && (!oldest || q[0].at < oldest[1][0].at)) oldest = [addr, q];
    if (!oldest) { mboxRooms.delete(big); pick(); continue; }
    const it = oldest[1].shift();
    oldest[1].bytes -= it.n; big.mboxBytes -= it.n; mboxTotal -= it.n;
    if (!oldest[1].length) big.mbox.delete(oldest[0]);
    boxesDirty();
    // Erst neu suchen, wenn der bisher grösste nicht mehr klar vorne liegt (spart Durchläufe).
    if (!big.mboxBytes || (guard % 16) === 0) pick();
  }
}
// Ausliefern in Paketen bis 128 KB; das nächste erst nach der Quittung (kein Rückstau).
function deliver(ws, room) {
  if (!ws.mbox || !room.mbox || ws.readyState !== ws.OPEN) return;
  if (ws.inflight && Date.now() - ws.inflight < 30000) {
    // Quittung steht aus: nach Ablauf der Sperre selbst erneut versuchen, nicht erst beim nächsten Anlass.
    if (!ws.mboxRetry) ws.mboxRetry = setTimeout(() => { ws.mboxRetry = null; const r = ws.room && rooms.get(ws.room); if (r) deliver(ws, r); }, 30000 - (Date.now() - ws.inflight) + 50);
    return;
  }
  const q = room.mbox.get(ws.mbox);
  if (!q || !q.length) { ws.inflight = 0; return; }
  const parts = [];
  let size = 0;
  const now = Date.now();
  for (const it of q) {
    if (it.x && it.x <= now) continue; // abgelaufen, aber noch nicht weggeräumt: nicht mehr ausliefern
    if (parts.length && size + it.n > MBOX_BATCH_BYTES) break;
    parts.push('{"id":"' + it.id + '","d":' + it.d + '}');
    size += it.n;
    if (parts.length >= 500) break;
  }
  if (!parts.length) { ws.inflight = 0; return; } // nur Abgelaufenes: kein leeres Paket, nichts zu quittieren
  ws.inflight = Date.now();
  send(ws, '{"type":"off","items":[' + parts.join(',') + ']}');
}
function recountCreds() {
  let n = 0;
  for (const r of rooms.values()) n += r.creds.size;
  credTotal = n;
}
function pruneRooms() {
  const now = Date.now();
  let total = 0;
  for (const room of rooms.values()) {
    expireMbox(room, now);
    total += room.mboxBytes || 0;
    // Abgelaufene Push-Adressen auch aus der gespeicherten Kopie entfernen.
    for (const m of [room.push, room.voip, room.apn]) if (m) for (const [a, s] of m) if (now - s.at > PUSH_TTL_MS) { m.delete(a); boxesDirty(); }
  }
  mboxTotal = total;
  for (const [key, room] of rooms) {
    for (const [h, exp] of room.tickets) if (exp <= now) room.tickets.delete(h);
    const idle = room.keep ? (room.proven ? KEPT_IDLE_MS : UNPROVEN_IDLE_MS) : ROOM_IDLE_MS;
    if (room.peers.size === 0 && now - room.idleSince > idle) {
      if (persisted(room)) dirty();
      if (room.mboxBytes) { mboxTotal -= room.mboxBytes; boxesDirty(); }
      mboxRooms.delete(room);
      rooms.delete(key);
    }
  }
  recountCreds();
}

// Räume aus einer Chat-Liste (keep) mit mindestens zwei Teilnehmern landen auf der Festplatte:
// Raum-Hash, Hashes der Zugangsschlüssel und der Zeitpunkt der letzten Nutzung. Ein Raum mit nur
// einem Zugang muss nicht überleben: sein Ersteller legt ihn beim nächsten Verbinden neu an.
// Geschrieben wird immer nur einmal gleichzeitig, über eine eigene Zwischendatei mit fsync;
// die vorige Fassung bleibt als .bak erhalten.
const persisted = (r) => r.keep && r.creds.size >= 2;
let saveTimer = null;
let saving = false;
let saveAgain = false;
let tmpSeq = 0;
// Leerlauf-Zeitpunkte gebündelt sichern: kein volles Speichern bei jedem Verlassen eines Raums.
let dirtySoonTimer = null;
function dirtySoon() {
  if (dirtySoonTimer) return;
  dirtySoonTimer = setTimeout(() => { dirtySoonTimer = null; dirty(); }, 60000);
  dirtySoonTimer.unref();
}
function dirty() {
  if (saving) { saveAgain = true; return; }
  if (saveTimer) return;
  saveTimer = setTimeout(saveRooms, 2000);
  saveTimer.unref();
}
// Eine Zeile je Raum (Kopf, Einträge, Schlusszeile mit der Anzahl): kein einzelner String über alle Räume,
// und eine an einer Zeilengrenze abgeschnittene Datei fällt auf. Unbewährte Räume nehmen ihre Beobachtungen
// (Zugang, erster Zeitpunkt, erneut verbunden) mit, ohne Netz-Angaben: Ein Neustart setzt die 20 Stunden nicht zurück.
function writeRooms(fd) {
  const now = Date.now();
  let n = 0;
  fs.writeSync(fd, '{"t":' + now + ',"v":3}\n');
  for (const [key, r] of rooms) {
    if (!persisted(r)) continue;
    const o = { c: [...r.creds], i: r.peers.size ? now : r.idleSince, p: r.proven ? 1 : 0, g: r.grants || 0 };
    if (!r.proven && r.seen instanceof Map && r.seen.size) o.s = [...r.seen].slice(0, 4).map(([c, x]) => [c, x.t, x.again ? 1 : 0]);
    fs.writeSync(fd, JSON.stringify([key, o]) + '\n');
    n++;
  }
  fs.writeSync(fd, '{"n":' + n + '}\n');
}
async function saveRooms() {
  saveTimer = null;
  saving = true;
  const tmp = ROOMS_FILE + '.' + process.pid + '.' + (++tmpSeq) + '.tmp';
  let fd = null;
  try {
    fs.mkdirSync(path.dirname(ROOMS_FILE), { recursive: true, mode: 0o700 });
    fd = fs.openSync(tmp, 'w', 0o600);
    writeRooms(fd);
    fs.fsyncSync(fd);
    fs.closeSync(fd); fd = null;
    try { fs.renameSync(ROOMS_FILE, ROOMS_FILE + '.bak'); } catch {}
    fs.renameSync(tmp, ROOMS_FILE);
    try { const dfd = fs.openSync(path.dirname(ROOMS_FILE), 'r'); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); } } catch {}
  } catch (err) {
    console.error('Räume nicht gespeichert:', err && err.code);
    if (fd !== null) try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(tmp); } catch {}
  } finally {
    saving = false;
    if (saveAgain) { saveAgain = false; dirty(); }
  }
}
// Datei zeilenweise lesen; Mehrbyte-Zeichen an den Puffergrenzen setzt der StringDecoder zusammen.
// Gibt zurück, was nach der letzten Zeile übrig bleibt (beim alten Format: die ganze Datei als eine Zeile).
function readLines(file, onLine) {
  const fd = fs.openSync(file, 'r');
  try {
    const dec = new StringDecoder('utf8');
    const buf = Buffer.alloc(4 * 1024 * 1024);
    let rest = '', n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      rest += dec.write(buf.subarray(0, n));
      let j;
      while ((j = rest.indexOf('\n')) >= 0) { const line = rest.slice(0, j); rest = rest.slice(j + 1); onLine(line); }
    }
    return rest + dec.end();
  } finally { fs.closeSync(fd); }
}
// Zeilenformat (Kopf, Einträge, ab v3 eine Schlusszeile mit der Anzahl) oder altes Format (ein JSON-Objekt).
// Wirft bei einer abgeschnittenen oder beschädigten Datei; dann greift der Aufrufer auf .bak zurück.
function readEntries(file, oldEntries, onEntry) {
  let head = null, count = 0, end = null;
  const rest = readLines(file, (line) => {
    if (head === null) { head = JSON.parse(line); if (!head || (head.v !== 2 && head.v !== 3)) throw new Error('Kopf'); return; }
    if (end !== null) throw new Error('nach Schluss');
    const e = JSON.parse(line);
    if (!Array.isArray(e)) { if (e && Number.isInteger(e.n)) end = e.n; return; }
    count++;
    if (typeof e[0] === 'string' && e[1] && typeof e[1] === 'object') onEntry(e[0], e[1]);
  });
  if (head === null) {
    if (!rest.trim()) throw new Error('leer');
    for (const [k, r] of oldEntries(JSON.parse(rest))) if (r && typeof r === 'object') onEntry(k, r);
    return;
  }
  if (rest.trim()) throw new Error('abgeschnitten');
  if (head.v === 3 && end !== count) throw new Error('unvollständig');
}
function loadRooms() {
  const now = Date.now();
  for (const f of [ROOMS_FILE, ROOMS_FILE + '.bak']) {
    const got = new Map();
    try {
      readEntries(f, (d) => Object.entries(d || {}), (key, r) => {
        if (!HEX64.test(key) || !Array.isArray(r.c) || !Number.isFinite(r.i) || now - r.i > KEPT_IDLE_MS) return;
        const creds = new Set(r.c.filter((h) => typeof h === 'string' && HEX64.test(h)).slice(0, MAX_CREDS_PER_ROOM));
        if (!creds.size) return;
        // Ältere Sicherungen ohne «p»: als bewährt übernehmen (sie stammen aus der Zeit vor dieser Unterscheidung).
        const room = { peers: new Map(), creds, tickets: new Map(), idleSince: r.i, keep: true, proven: r.p !== 0, grants: Number.isInteger(r.g) ? Math.max(0, Math.min(r.g, MAX_GRANTS_PER_ROOM)) : 0 };
        if (!room.proven && Array.isArray(r.s)) {
          // Netz unbekannt (nicht gespeichert): zählt nur für «erneut nach 20 h», bis sich der Zugang wieder verbindet.
          const seen = r.s.filter((x) => Array.isArray(x) && typeof x[0] === 'string' && HEX64.test(x[0]) && Number.isFinite(x[1])).slice(0, 4)
            .map((x) => [x[0], { n: '', r: true, t: Math.min(x[1], now), again: x[2] === 1 }]);
          if (seen.length) room.seen = new Map(seen);
        }
        got.set(key, room);
      });
    } catch (err) {
      if (err && err.code !== 'ENOENT') console.error('Räume aus ' + path.basename(f) + ' nicht lesbar, versuche die Sicherung');
      continue;
    }
    for (const [k, r] of got) rooms.set(k, r);
    break;
  }
  recountCreds();
}
setInterval(() => {
  pruneRooms();
  const now = Date.now();
  for (const [ip, hits] of roomCreates) if (!hits.some((t) => now - t < 3600000)) roomCreates.delete(ip);
  for (const [k, d] of roomDays) if (now - d[1] >= 864e5) roomDays.delete(k);
  for (const [k, d] of mboxNet) if (now - d[1] >= 3600000) mboxNet.delete(k);
}, 60 * 1000).unref();
loadRooms();
// Beim Beenden: alles, was nicht ohnehin gespeichert ist, kurz sichern.
function saveLive() {
  const now = Date.now();
  const out = {};
  for (const [key, r] of rooms) {
    const x = [...r.tickets].filter(([, exp]) => exp > now);
    const keepCreds = !persisted(r) && r.creds.size && (r.peers.size || now - r.idleSince < ROOM_IDLE_MS);
    if (!x.length && !keepCreds) continue;
    out[key] = { c: keepCreds ? [...r.creds] : [], k: !!r.keep, x, i: r.peers.size ? now : r.idleSince };
  }
  if (!Object.keys(out).length) return;
  try {
    fs.mkdirSync(path.dirname(LIVE_FILE), { recursive: true, mode: 0o700 });
    fs.writeFileSync(LIVE_FILE + '.tmp', JSON.stringify({ t: now, r: out }), { mode: 0o600 });
    fs.renameSync(LIVE_FILE + '.tmp', LIVE_FILE);
  } catch (err) { console.error('Kurzzeit-Sicherung fehlgeschlagen:', err && err.code); }
}
function loadLive() {
  let data = null;
  try { data = JSON.parse(fs.readFileSync(LIVE_FILE, 'utf8')); } catch { return; }
  try { fs.unlinkSync(LIVE_FILE); } catch {}
  const now = Date.now();
  if (!data || !Number.isFinite(data.t) || now - data.t > LIVE_MAX_AGE_MS || now < data.t - 60000 || !data.r || typeof data.r !== 'object') return;
  let n = 0;
  for (const [key, r] of Object.entries(data.r)) {
    if (n >= MAX_ROOMS || !HEX64.test(key) || !r || !Array.isArray(r.c) || !Array.isArray(r.x)) continue;
    let room = rooms.get(key);
    if (!room) {
      const creds = new Set(r.c.filter((h) => typeof h === 'string' && HEX64.test(h)).slice(0, MAX_CREDS_PER_ROOM));
      if (!creds.size) continue;
      room = { peers: new Map(), creds, tickets: new Map(), idleSince: Number.isFinite(r.i) ? Math.min(r.i, now) : now, keep: r.k === true };
      rooms.set(key, room);
    }
    for (const t of r.x.slice(0, MAX_TICKETS_PER_ROOM)) {
      if (Array.isArray(t) && typeof t[0] === 'string' && HEX64.test(t[0]) && Number.isFinite(t[1]) && t[1] > now && t[1] <= now + TICKET_TTL_MS) room.tickets.set(t[0], t[1]);
    }
    if (r.m || r.p || r.v) addBoxes(room, r, now); // Format vor boxes.json
    n += 1;
  }
  if (n) console.log('Nach Neustart wiederhergestellt: ' + n + ' Räume');
}
// ---------- Support-Eingang ----------
let supportBox = [];
const supportHits = new Map();
function pruneSupport(now) { supportBox = supportBox.filter((x) => now - x.at < SUPPORT_TTL_MS); }
function saveSupport() {
  try {
    fs.mkdirSync(path.dirname(SUPPORT_FILE), { recursive: true, mode: 0o700 });
    fs.writeFileSync(SUPPORT_FILE + '.tmp', JSON.stringify(supportBox), { mode: 0o600 });
    fs.renameSync(SUPPORT_FILE + '.tmp', SUPPORT_FILE);
    return true;
  } catch (err) { console.error('Support-Eingang nicht gespeichert:', err && err.code); return false; }
}
try {
  const d = JSON.parse(fs.readFileSync(SUPPORT_FILE, 'utf8'));
  if (Array.isArray(d)) supportBox = d.filter((x) => x && typeof x.id === 'string' && typeof x.box === 'string' && Number.isFinite(x.at)).slice(0, SUPPORT_MAX);
} catch {}
setInterval(() => { const now = Date.now(); for (const [ip, h] of supportHits) if (!h.some((t) => now - t < 3600000)) supportHits.delete(ip); }, 600000).unref();
// ---------- Postfächer dauerhaft sichern ----------
// Offline-Nachrichten (verschlüsselt) und Push-Adressen überleben Neustarts und Abstürze:
// alle 30 s geschrieben, wenn sich etwas geändert hat (alle Räume mit Postfach oder Push-Adresse).
const BOX_FILE = path.join(path.dirname(ROOMS_FILE), 'boxes.json');
let boxTimer = null;
// Abstand passt sich der Dauer an: braucht eine Sicherung lange (viele Postfächer), wartet die nächste
// entsprechend länger, damit der Dienst nicht ständig mit Schreiben beschäftigt ist (höchstens 5 Minuten).
let boxDelay = 30000;
function boxesDirty() { if (!boxTimer) boxTimer = setTimeout(saveBoxes, boxDelay); }
function saveBoxes() {
  clearTimeout(boxTimer);
  boxTimer = null;
  const now = Date.now();
  // Raum für Raum in die Datei schreiben: kein einzelner String über alle Postfächer (Speicherspitzen).
  let fd = null, first = true;
  try {
    fs.mkdirSync(path.dirname(BOX_FILE), { recursive: true, mode: 0o700 });
    fd = fs.openSync(BOX_FILE + '.tmp', 'w', 0o600);
    // Eine Zeile je Raum (nach der Kopfzeile): Laden geht so Zeile für Zeile, ohne die ganze Datei als einen String.
    fs.writeSync(fd, '{"t":' + now + ',"v":3}\n');
    let count = 0;
  for (const [key, r] of rooms) {
    const m = r.mbox && r.mbox.size ? [...r.mbox].map(([a, q]) => [a, q.filter((it) => it.x > now).map((it) => [it.id, it.at, it.d, it.x])]).filter(([, q]) => q.length) : [];
    const p = r.push && r.push.size ? [...r.push].map(([a, s]) => [a, s.ep, s.at]) : [];
    const v = r.voip && r.voip.size ? [...r.voip].map(([a, s]) => [a, s.t, s.dev ? 1 : 0, s.at, s.nb ? 1 : 0]) : [];
    const n = r.apn && r.apn.size ? [...r.apn].map(([a, s]) => [a, s.t, s.dev ? 1 : 0, s.at, s.nb ? 1 : 0]) : [];
    if (!m.length && !p.length && !v.length && !n.length) continue;
    const o = {};
    if (n.length) o.n = n;
    if (m.length) o.m = m;
    if (p.length) o.p = p;
    if (v.length) o.v = v;
    fs.writeSync(fd, JSON.stringify([key, o]) + '\n');
    first = false;
    count++;
  }
    fs.writeSync(fd, '{"n":' + count + '}\n'); // Schlusszeile: eine abgeschnittene Datei fällt beim Laden auf
    fs.fsyncSync(fd);
    fs.closeSync(fd); fd = null;
    // Vorige Fassung als .bak behalten (loadBoxes greift darauf zurück), dann die neue an ihren Platz.
    try { fs.renameSync(BOX_FILE, BOX_FILE + '.bak'); } catch {}
    fs.renameSync(BOX_FILE + '.tmp', BOX_FILE);
    try { const dfd = fs.openSync(path.dirname(BOX_FILE), 'r'); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); } } catch {}
  } catch (err) {
    console.error('Postfach-Sicherung fehlgeschlagen:', err && err.code);
    if (fd !== null) try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(BOX_FILE + '.tmp'); } catch {}
  }
  boxDelay = Math.min(300000, Math.max(30000, (Date.now() - now) * 20));
}
function addBoxes(room, r, now) {
  for (const [a, ep, at] of Array.isArray(r.p) ? r.p.slice(0, MBOX_ROOM_BOXES) : []) {
    const clean = cleanEndpoint(ep);
    if (typeof a !== 'string' || !HEX64.test(a) || !clean || !Number.isFinite(at) || now - at > PUSH_TTL_MS) continue;
    if (!room.push) room.push = new Map();
    room.push.set(a, { ep: clean, at });
  }
  for (const [field, list] of [['voip', r.v], ['apn', r.n]]) {
    for (const [a, t, dev, at, nb] of Array.isArray(list) ? list.slice(0, MBOX_ROOM_BOXES) : []) {
      if (typeof a !== 'string' || !HEX64.test(a) || typeof t !== 'string' || !VOIP_RE.test(t) || !Number.isFinite(at) || now - at > PUSH_TTL_MS) continue;
      if (!room[field]) room[field] = new Map();
      room[field].set(a, { t, dev: dev === 1, at, nb: nb === 1 });
    }
  }
  // Postfächer: nur gültige, noch nicht abgelaufene Einträge, erneut gegen das Schema geprüft
  for (const [a, items] of Array.isArray(r.m) ? r.m.slice(0, MBOX_ROOM_BOXES) : []) {
    if (typeof a !== 'string' || !HEX64.test(a) || !Array.isArray(items)) continue;
    for (const it of items.slice(0, MBOX_MAX_ITEMS)) {
      if (!Array.isArray(it) || typeof it[0] !== 'string' || !ID_RE.test(it[0]) || !Number.isFinite(it[1]) || now - it[1] > MBOX_TTL_MS || (it[3] !== undefined && !(Number.isFinite(it[3]) && it[3] > now)) || typeof it[2] !== 'string') continue;
      let data;
      try { data = cleanData(JSON.parse(it[2])); } catch { data = null; }
      if (!data || data.t !== 'off') continue;
      const d = JSON.stringify(data);
      if (!room.mbox) { room.mbox = new Map(); room.mboxBytes = 0; }
      let q = room.mbox.get(a);
      if (!q) { q = []; q.bytes = 0; room.mbox.set(a, q); }
      if (q.bytes + d.length > MBOX_MAX_BYTES || room.mboxBytes + d.length > MBOX_ROOM_BYTES || mboxTotal + d.length > MBOX_TOTAL_BYTES) continue;
      q.push({ id: it[0], at: it[1], x: Number.isFinite(it[3]) ? Math.min(it[3], it[1] + MBOX_TTL_MS) : it[1] + MBOX_DEFAULT_DAYS * DAY_MS, d, n: d.length });
      q.bytes += d.length;
      room.mboxBytes += d.length;
      mboxTotal += d.length;
      mboxRooms.add(room);
    }
  }
}
function loadBoxes() {
  for (const f of [BOX_FILE, BOX_FILE + '.bak']) {
    try { if (loadBoxFile(f)) return; } catch (e) {
      if (e && e.code !== 'ENOENT') console.error('Postfach-Datei unlesbar:', path.basename(f));
      // Halb Geladenes verwerfen, bevor die vorige Fassung gelesen wird (sonst doppelt).
      for (const r of rooms.values()) { r.mbox = null; r.mboxBytes = 0; r.push = null; r.voip = null; r.apn = null; }
      mboxTotal = 0; mboxRooms.clear();
    }
  }
}
// Liest Zeile für Zeile (Format 2 und 3) oder, bei älteren Dateien, das ganze JSON auf einmal.
function loadBoxFile(file) {
  const now = Date.now();
  readEntries(file, (d) => (d && d.r && typeof d.r === 'object' ? Object.entries(d.r) : []), (key, r) => {
    const room = rooms.get(key);
    if (room) addBoxes(room, r, now); // Raum nicht mehr bekannt: verfallen lassen
  });
  return true;
}
setInterval(() => { const now = Date.now(); for (const r of rooms.values()) expireMbox(r, now); }, 3600000).unref();
// IPv6-Adresse auf ihr /64-Netz kürzen, auch bei '::'-Kurzschreibweise (2001:db8::5 -> 2001:db8:0:0::/64).
function prefix64(addr) {
  const a = addr.split('%')[0];
  const [head, tail] = a.includes('::') ? a.split('::') : [a, null];
  const h = head ? head.split(':') : [];
  const t = tail === null ? [] : (tail ? tail.split(':') : []);
  const full = tail === null ? h : [...h, ...new Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  return full.slice(0, 4).map((x) => (parseInt(x, 16) || 0).toString(16)).join(':') + '::/64';
}
const roomCreates = new Map(); // ip -> Zeitpunkte der Neuanlagen (nur Arbeitsspeicher, max. 1 h)
const roomDays = new Map(); // Netz -> [Anzahl, Tagesbeginn] (nur Arbeitsspeicher)
let tableFullUntil = 0; // Tabelle voll und nichts verdrängbar: kurz nicht erneut suchen
// Hash-Grenze erreicht: einen Raum ohne verbundene Teilnehmer verdrängen, den mit den meisten Hashes zuerst.
// Gespeicherte Chats sind geschützt, solange sie benutzt werden: unbewährte erst nach 7 Tagen ohne Nutzung,
// bewährte erst nach PROVEN_EVICT_IDLE_MS. Eben umgezogene oder junge Gruppen trifft es so nicht.
const CREDS_EVICT_IDLE_MS = Number.isFinite(Number(process.env.CREDS_EVICT_IDLE_MS)) && process.env.CREDS_EVICT_IDLE_MS !== undefined ? Number(process.env.CREDS_EVICT_IDLE_MS) : 7 * 24 * 60 * 60 * 1000;
function evictForCreds(now) {
  let victim = null;
  for (const [k, r] of rooms) {
    if (r.peers.size) continue;
    const idle = now - r.idleSince;
    if (persisted(r) && idle < (r.proven ? PROVEN_EVICT_IDLE_MS : CREDS_EVICT_IDLE_MS)) continue;
    if (!victim || r.creds.size > victim[1].creds.size || (r.creds.size === victim[1].creds.size && r.idleSince < victim[1].idleSince)) victim = [k, r];
  }
  if (!victim || victim[1].creds.size < 3) return false;
  credTotal -= victim[1].creds.size;
  if (victim[1].mboxBytes) { mboxTotal -= victim[1].mboxBytes; boxesDirty(); }
  mboxRooms.delete(victim[1]);
  rooms.delete(victim[0]);
  if (persisted(victim[1])) dirty();
  return true;
}
// Verdrängen, bis need weitere Hashes Platz haben (höchstens 8 Räume je Anfrage).
function credRoom(need, now) {
  for (let i = 0; i < 8 && credTotal + need > MAX_CREDS_TOTAL; i++) if (!evictForCreds(now)) break;
  return credTotal + need <= MAX_CREDS_TOTAL;
}
function dayCount(k, now) { const d = roomDays.get(k); return d && now - d[1] < 864e5 ? d[0] : 0; }
function dayAdd(k, now) { const d = roomDays.get(k); if (d && now - d[1] < 864e5) d[0] += 1; else roomDays.set(k, [1, now]); }
function makeRoom(key, addr) {
  const now = Date.now();
  // IPv6: Limit pro /64-Netz, sonst wechselt ein Angreifer einfach die Adresse.
  const ip = addr.includes(':') && !addr.startsWith('::ffff:') ? prefix64(addr) : addr;
  const hits = (roomCreates.get(ip) || []).filter((t) => now - t < 3600000);
  if (hits.length >= (ip === 'tor' ? ONION_ROOMS_HOUR : MAX_ROOMS_PER_IP_HOUR)) return null;
  const net48 = ip.endsWith('::/64') ? ip.split(':').slice(0, 3).join(':') + '::/48' : null;
  const hits48 = net48 ? (roomCreates.get(net48) || []).filter((t) => now - t < 3600000) : null;
  if (hits48 && hits48.length >= MAX_ROOMS_PER_NET48_HOUR) return null;
  if (dayCount(ip, now) >= (ip === 'tor' ? ONION_ROOMS_DAY : MAX_ROOMS_PER_IP_DAY)) return null;
  if (net48 && dayCount(net48, now) >= MAX_ROOMS_PER_NET48_DAY) return null;
  if (!credRoom(1, now)) return null;
  // Gezählt wird, was etwas kostet: eine Anlage (Stunde und Tag) oder eine vergebliche Suche bei voller Tabelle
  // (nur Stunde). Ablehnungen, solange die Tabelle bekanntermassen voll ist, zählen nicht: Sonst sperrten sich
  // die Geräte eines Netzes mit ihren Wiederholungen selbst für einen Tag aus.
  const count = (day) => {
    hits.push(now); roomCreates.set(ip, hits);
    if (hits48) { hits48.push(now); roomCreates.set(net48, hits48); }
    if (day) { dayAdd(ip, now); if (net48) dayAdd(net48, now); }
  };
  if (rooms.size >= MAX_ROOMS) {
    if (now < tableFullUntil) return null;
    pruneRooms();
    if (rooms.size >= MAX_ROOMS) {
      // Verdrängt wird nur ein Raum ohne verbundene Teilnehmer, in dieser Reihenfolge: nicht gespeicherte,
      // gespeicherte ohne Bewährung, bewährte erst nach 30 Tagen ohne Nutzung. Jeweils der am längsten unbenutzte,
      // Räume ohne Postfach-Inhalt zuerst. Bewährte, kürzlich benutzte Chats bleiben: dann lieber ablehnen.
      let victim = null;
      for (const [k, r] of rooms) {
        if (r.peers.size) continue;
        const kept = persisted(r);
        if (kept && r.proven && now - r.idleSince < PROVEN_EVICT_IDLE_MS) continue;
        const rank = (kept ? (r.proven ? 8 : 4) : 0) + (r.keep ? 2 : 0) + (r.mboxBytes ? 1 : 0);
        if (!victim || rank < victim[2] || (rank === victim[2] && r.idleSince < victim[1].idleSince)) victim = [k, r, rank];
      }
      if (!victim) { tableFullUntil = now + 10000; count(false); return null; }
      if (victim[1].mboxBytes) { mboxTotal -= victim[1].mboxBytes; boxesDirty(); }
      credTotal -= victim[1].creds.size;
      mboxRooms.delete(victim[1]);
      rooms.delete(victim[0]);
      if (persisted(victim[1])) dirty();
    }
  }
  count(true);
  const room = { peers: new Map(), creds: new Set(), tickets: new Map(), idleSince: Date.now(), proven: false };
  rooms.set(key, room);
  return room;
}
const ID_RE = /^[0-9a-f]{32}$/;
const B64U = /^[A-Za-z0-9_-]*$/;

// Strenge Prüfung der weitergeleiteten Daten: nur bekannte, flache String-Felder mit
// Längenobergrenzen. Nichts vom Client wird ungeprüft neu serialisiert.
const SCHEMA = {
  hello: { x: [43, 43], qk: [2091, 2091], ex: [43, 43], eek: [2091, 2091], n: [22, 22], to: [43, 43, true], tn: [22, 22, true], ct: [2091, 2091, true], ci: [2091, 2091, true], mac: [43, 43] },
  msg: { h: [4235, 4235], iv: [16, 16], ct: [1, 60000] },
  off: { k: [11, 16], e: [43, 43], q: [2091, 2091], iv: [16, 16], ct: [1, 60000] },
};
function cleanData(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return null;
  const spec = Object.hasOwn(SCHEMA, d.t) ? SCHEMA[d.t] : null;
  if (!spec) return null;
  const out = { t: d.t };
  for (const key of Object.keys(d)) {
    if (key === 't') continue;
    if (!Object.prototype.hasOwnProperty.call(spec, key)) return null;
  }
  for (const [key, [min, max, optional]] of Object.entries(spec)) {
    const v = d[key];
    if (v === undefined && optional) continue;
    if (typeof v !== 'string' || v.length < min || v.length > max || !B64U.test(v)) return null;
    out[key] = v;
  }
  return out;
}

loadLive(); // erst hier: braucht SCHEMA und ID_RE
recountCreds();
loadBoxes(); // nach den Räumen: Postfächer nur für bekannte Räume

function send(ws, str) {
  if (ws.readyState !== ws.OPEN) return;
  if (ws.bufferedAmount + (typeof str === 'string' ? str.length : 0) > MAX_BUFFERED) { ws.close(CLOSE.SLOW, 'slow'); ws.terminate(); return; }
  ws.send(str);
}

function leave(ws) {
  if (!ws.room) return;
  const room = rooms.get(ws.room);
  if (room) {
    room.peers.delete(ws.id);
    const msg = JSON.stringify({ type: 'leave', id: ws.id });
    for (const peer of room.peers.values()) send(peer, msg);
    if (room.peers.size === 0) { room.idleSince = Date.now(); if (persisted(room)) dirtySoon(); } // gebündelt mitschreiben (höchstens jede Minute), auch falls der Dienst hart beendet wird
  }
  ws.room = null;
}

function handleMessage(ws, raw, isBinary) {
  // Token-Bucket gegen Flutung
  const now = Date.now();
  ws.tokens = Math.min(RATE_BURST, ws.tokens + ((now - ws.last) / 1000) * RATE_PER_SEC);
  ws.last = now;
  if (ws.tokens < 1) return ws.close(CLOSE.RATE, 'rate');
  ws.tokens -= 1;

  if (isBinary) return ws.close(CLOSE.BAD, 'text only');
  let msg;
  try { msg = JSON.parse(raw.toString('utf8')); } catch { return ws.close(CLOSE.BAD, 'bad json'); }
  if (!msg || typeof msg !== 'object') return ws.close(CLOSE.BAD, 'bad');

  if (msg.type === 'join') {
    // Beitritt nur mit Token, das aus dem Raumgeheimnis abgeleitet ist. Der Server kennt
    // nur dessen Hash: Wer bloss die Raum-ID (den Hash) kennt, kommt nicht hinein.
    // Zutritt: eigener Zugangsschlüssel (cred) ODER ein Einmal-Ticket, das dabei verbraucht wird.
    // Einen Raum anlegen darf nur, wer kein Ticket bringt (der Einladende).
    if (ws.room || typeof msg.token !== 'string' || !HEX64.test(msg.token)) return ws.close(CLOSE.BAD, 'bad join');
    if (typeof msg.cred !== 'string' || !HEX64.test(msg.cred)) return ws.close(CLOSE.BAD, 'bad join');
    if (msg.ticket !== undefined && (typeof msg.ticket !== 'string' || !HEX64.test(msg.ticket))) return ws.close(CLOSE.BAD, 'bad join');
    if (msg.keep !== undefined && msg.keep !== true) return ws.close(CLOSE.BAD, 'bad join');
    const roomKey = hashOf('sx-room', msg.token);
    const credH = hashOf('sx-cred', msg.cred);
    let room = rooms.get(roomKey);
    if (!room) {
      if (msg.ticket) return ws.close(CLOSE.NOT_INVITED, 'not invited');
      room = makeRoom(roomKey, ws.ip);
      if (!room) return ws.close(CLOSE.SERVER_FULL, 'busy');
      room.creds.add(credH); credTotal++;
      ws.made = Date.now(); // darf gleich danach Zugänge für eine umziehende Gruppe anmelden (creds)
    } else if (!room.creds.has(credH)) {
      const tH = msg.ticket ? hashOf('sx-ticket', msg.ticket) : null;
      const exp = tH && room.tickets.get(tH);
      if (!exp || exp <= Date.now() || room.creds.size >= MAX_CREDS_PER_ROOM) return ws.close(CLOSE.NOT_INVITED, 'not invited');
      if (credTotal >= MAX_CREDS_TOTAL) return ws.close(CLOSE.SERVER_FULL, 'busy');
      if (room.peers.size >= MAX_PEERS_PER_ROOM) return ws.close(CLOSE.ROOM_FULL, 'room full');
      room.tickets.delete(tH); // genau ein Beitritt pro Ticket
      room.creds.add(credH); credTotal++;
      if (persisted(room)) dirty();
    }
    // Wer den Raum in seiner Chat-Liste speichert, hält ihn auf dem Server (nur Hashes, siehe saveRooms).
    if (msg.keep && !room.keep) { room.keep = true; if (persisted(room)) dirty(); }
    // Dieselbe Person verbindet sich neu (Netzwechsel): die alte, meist schon tote Verbindung
    // zuerst sauber abmelden. Ist die alte noch lebendig, war der Tab kopiert: sie erfährt es (4008).
    for (const other of room.peers.values()) {
      if (other.credH === credH) { leave(other); other.close(CLOSE.REPLACED, 'replaced'); }
    }
    if (room.peers.size >= MAX_PEERS_PER_ROOM) return ws.close(CLOSE.ROOM_FULL, 'room full');
    ws.credH = credH;
    // Bewährt: zwei verschiedene Zugänge aus zwei verschiedenen Netzen (IPv4-Adresse, IPv6-/48), oder zwei
    // verschiedene Zugänge, die sich beide nach mehr als 20 Stunden erneut verbunden haben (gleiches Netz, Tor).
    // Einer allein mit zwei Verbindungen aus einem Netz bekommt das nicht sofort.
    if (!room.proven) {
      if (!(room.seen instanceof Map)) room.seen = new Map();
      const now = Date.now();
      const e = room.seen.get(credH);
      if (!e) { if (room.seen.size < 16) room.seen.set(credH, { n: ws.net || netOf(ws.ip), t: now, again: false }); }
      else {
        if (e.r) { e.n = ws.net || netOf(ws.ip); e.r = false; } // nach einem Neustart: Netz wieder bekannt
        if (now - e.t > 20 * 3600000) e.again = true;
      }
      const all = [...room.seen.values()];
      const nets = new Set(all.filter((x) => !x.r).map((x) => x.n));
      if (room.seen.size >= 2 && (nets.size >= 2 || all.filter((x) => x.again).length >= 2)) {
        room.proven = true; room.seen = null; if (persisted(room)) dirty();
      }
    }
    const peers = [...room.peers.keys()];
    room.peers.set(ws.id, ws);
    ws.room = roomKey;
    clearTimeout(ws.joinTimer);
    return send(ws, JSON.stringify({ type: 'welcome', id: ws.id, peers }));
  }

  if (msg.type === 'creds') {
    // Gruppe zieht um (ein Admin hat jemanden entfernt): Wer den neuen Raum eben angelegt hat, meldet
    // einmal die Hashes der Zugangsschlüssel der verbleibenden Mitglieder an. Die Schlüssel selbst
    // schickt er nur Ende-zu-Ende verschlüsselt an die Mitglieder; der Server sieht nur Hashes.
    if (!ws.room || !ws.made || Date.now() - ws.made > 120000) return ws.close(CLOSE.BAD, 'bad creds');
    if (!Array.isArray(msg.hs) || msg.hs.length > MAX_CREDS_PER_ROOM || !msg.hs.every((h) => typeof h === 'string' && HEX64.test(h))) return ws.close(CLOSE.BAD, 'bad creds');
    const room = rooms.get(ws.room);
    if (!room) return;
    ws.made = 0; // nur einmal
    const fresh = [...new Set(msg.hs)].filter((h) => !room.creds.has(h));
    // Ganz oder gar nicht: Eine stille Teilanmeldung liesse Mitglieder dauerhaft draussen.
    if (room.creds.size + fresh.length > MAX_CREDS_PER_ROOM) return send(ws, '{"type":"creds","ok":false}');
    if (!credRoom(fresh.length, Date.now())) return send(ws, '{"type":"creds","ok":false}');
    // Die Hashes kosten Raum-Kontingent des Netzes, wie eine Anlage je 8 Hashes (gegen das Füllen der Hash-Grenze).
    const now = Date.now();
    const cip = String(ws.ip || '').includes(':') && !String(ws.ip).startsWith('::ffff:') ? prefix64(ws.ip) : String(ws.ip || '');
    const c48 = cip.endsWith('::/64') ? cip.split(':').slice(0, 3).join(':') + '::/48' : null;
    const units = Math.ceil(fresh.length / CREDS_PER_ROOM_UNIT);
    if (units && (dayCount(cip, now) + units > (cip === 'tor' ? ONION_ROOMS_DAY : MAX_ROOMS_PER_IP_DAY) || (c48 && dayCount(c48, now) + units > MAX_ROOMS_PER_NET48_DAY))) return send(ws, '{"type":"creds","ok":false}');
    for (let i = 0; i < units; i++) { dayAdd(cip, now); if (c48) dayAdd(c48, now); }
    for (const h of fresh) { room.creds.add(h); credTotal++; }
    room.keep = true;
    if (persisted(room)) dirty();
    return send(ws, '{"type":"creds","ok":true}');
  }

  if (msg.type === 'grant') {
    // Dauerhafter Zugang für genau einen Dritten (Support): der Teilnehmer meldet den Hash eines
    // Zugangsschlüssels, den er versiegelt nur an den Support schickt. Höchstens zwei je Raum.
    if (!ws.room || typeof msg.h !== 'string' || !HEX64.test(msg.h)) return ws.close(CLOSE.BAD, 'bad grant');
    const room = rooms.get(ws.room);
    if (!room) return;
    room.grants = room.grants || 0;
    if (room.creds.has(msg.h)) return send(ws, '{"type":"granted"}');
    if (room.grants >= MAX_GRANTS_PER_ROOM || room.creds.size >= MAX_CREDS_PER_ROOM || credTotal >= MAX_CREDS_TOTAL) return send(ws, '{"type":"granted","ok":false}');
    room.grants += 1;
    room.creds.add(msg.h);
    credTotal++;
    room.keep = true;
    if (persisted(room)) dirty();
    return send(ws, '{"type":"granted"}');
  }

  if (msg.type === 'sdrop') {
    // Anonyme Support-Anfrage ablegen (vor jedem Beitritt, ohne Raum).
    if (ws.room || typeof msg.box !== 'string' || msg.box.length > SUPPORT_BOX_MAX || !/^[A-Za-z0-9_-]+$/.test(msg.box)) return ws.close(CLOSE.BAD, 'bad sdrop');
    const now = Date.now();
    const wip = String(ws.ip || ''); const sk = wip.includes(':') && !wip.startsWith('::ffff:') ? prefix64(wip) : wip; // IPv6: pro /64-Netz
    const hits = (supportHits.get(sk) || []).filter((t) => now - t < 3600000);
    if (hits.length >= SUPPORT_PER_IP_HOUR) return send(ws, '{"type":"sdrop","ok":false}');
    // Zusätzlich je IPv6-/48 (viele /64 eines Netzes zählen zusammen).
    const s48 = netOf(sk);
    const hits48 = s48 !== sk ? (supportHits.get(s48) || []).filter((t) => now - t < 3600000) : null;
    if (hits48 && hits48.length >= SUPPORT_PER_IP_HOUR * 3) return send(ws, '{"type":"sdrop","ok":false}');
    hits.push(now); supportHits.set(sk, hits);
    if (hits48) { hits48.push(now); supportHits.set(s48, hits48); }
    pruneSupport(now);
    if (supportBox.length >= SUPPORT_MAX) return send(ws, '{"type":"sdrop","ok":false}');
    const item = { id: crypto.randomBytes(8).toString('hex'), at: now - (now % 3600000), box: msg.box }; // Zeit nur auf die Stunde
    supportBox.push(item);
    // Erfolg erst melden, wenn es auf der Platte liegt; sonst zurücknehmen, der Client versucht es erneut.
    if (!saveSupport()) { supportBox.splice(supportBox.indexOf(item), 1); return send(ws, '{"type":"sdrop","ok":false}'); }
    return send(ws, '{"type":"sdrop","ok":true}');
  }

  if (msg.type === 'sfetch' || msg.type === 'sack') {
    // Das Support-Gerät holt ab bzw. quittiert.
    if (ws.room || !SUPPORT_FETCH_HASH || typeof msg.k !== 'string' || msg.k.length > 128) return ws.close(CLOSE.BAD, 'bad');
    const a = Buffer.from(hashOf('sx-desk', msg.k), 'hex'); const b = Buffer.from(SUPPORT_FETCH_HASH, 'hex');
    if (!crypto.timingSafeEqual(a, b)) return ws.close(CLOSE.NOT_INVITED, 'no');
    pruneSupport(Date.now());
    if (msg.type === 'sfetch') return send(ws, JSON.stringify({ type: 'sbox', items: supportBox.slice(0, 50).map((x) => ({ id: x.id, box: x.box })) }));
    if (!Array.isArray(msg.ids)) return ws.close(CLOSE.BAD, 'bad');
    const del = new Set(msg.ids.filter((x) => typeof x === 'string').slice(0, 100));
    supportBox = supportBox.filter((x) => !del.has(x.id));
    saveSupport();
    return send(ws, '{"type":"sacked"}');
  }

  if (msg.type === 'invite') {
    // Ein Teilnehmer meldet den Hash eines neuen Einmal-Tickets an.
    if (!ws.room || typeof msg.h !== 'string' || !HEX64.test(msg.h)) return ws.close(CLOSE.BAD, 'bad invite');
    const room = rooms.get(ws.room);
    if (!room) return;
    const now = Date.now();
    for (const [h, exp] of room.tickets) if (exp <= now) room.tickets.delete(h);
    if (room.tickets.has(msg.h)) return; // nicht verlängern: höchstens 10 Minuten ab der ersten Anmeldung
    // Pro Zugang (nicht pro Verbindung: Neuverbinden hilft nicht) höchstens 3 offene Tickets: niemand kann die
    // Einladungen anderer verdrängen. Das älteste eigene fällt nur weg, wenn das neue wirklich angenommen wird.
    if (!room.ticketBy) room.ticketBy = new Map();
    const own = (room.ticketBy.get(ws.credH) || []).filter((h) => room.tickets.has(h));
    const drop = own.length >= MAX_TICKETS_PER_CONN ? own.shift() : null;
    if (!drop && room.tickets.size >= MAX_TICKETS_PER_ROOM) { room.ticketBy.set(ws.credH, own); return; }
    if (drop) room.tickets.delete(drop);
    room.tickets.set(msg.h, now + TICKET_TTL_MS);
    own.push(msg.h);
    room.ticketBy.set(ws.credH, own);
    if (room.ticketBy.size > MAX_PEERS_PER_ROOM * 4) for (const [k, l] of room.ticketBy) if (!l.some((h) => room.tickets.has(h))) room.ticketBy.delete(k);
    return;
  }

  if (msg.type === 'turn') {
    // Zugangsdaten für das Anruf-Relay; ohne konfiguriertes Relay leere Liste.
    if (!ws.room) return;
    if (CF_TURN_KEY_ID && CF_TURN_TOKEN) {
      const now = Date.now();
      if (ws.turnAt && now - ws.turnAt < 3000) return; // gegen Flut: eine Anfrage je 3 s und Verbindung
      ws.turnAt = now;
      // Nur Räume, in denen sich schon zwei verschiedene Zugänge verbunden haben (kein Relay für Einzelgänger).
      const room = rooms.get(ws.room);
      if (!turnOk(room)) return send(ws, JSON.stringify({ type: 'turn', urls: [] }));
      if (!turnAllowed(ws.ip, now, room)) return send(ws, JSON.stringify({ type: 'turn', urls: [] }));
      turnBusy++;
      cfTurn().then((t) => { turnBusy--; send(ws, JSON.stringify(t ? { type: 'turn', ...t } : { type: 'turn', urls: [] })); });
      return;
    }
    const rm = rooms.get(ws.room);
    if (!TURN_SECRET || !TURN_URLS.length || !turnOk(rm)) return send(ws, JSON.stringify({ type: 'turn', urls: [] }));
    const username = Math.floor(Date.now() / 1000 + TURN_TTL_S) + ':' + crypto.randomBytes(8).toString('hex');
    const credential = crypto.createHmac('sha1', TURN_SECRET).update(username).digest('base64');
    return send(ws, JSON.stringify({ type: 'turn', urls: TURN_URLS, username, credential }));
  }

  if (msg.type === 'mbox') {
    // Das Gerät meldet sein Postfach (über das Geheimnis, nicht die Adresse) und holt ab.
    if (!ws.room || typeof msg.s !== 'string' || !HEX64.test(msg.s)) return ws.close(CLOSE.BAD, 'bad mbox');
    const room = rooms.get(ws.room);
    if (!room) return;
    ws.mbox = hashOf('sx-mbox', msg.s);
    ws.inflight = 0;
    if (msg.n === null) { if (room.apn) room.apn.delete(ws.mbox); }
    else if (typeof msg.n === 'string' && VOIP_RE.test(msg.n)) {
      if (!room.apn) room.apn = new Map();
      if (room.apn.has(ws.mbox) || room.apn.size < MBOX_ROOM_BOXES) room.apn.set(ws.mbox, { t: msg.n, dev: msg.vd === true, at: Date.now(), nb: msg.vb === APNS_BUNDLE });
    }
    // «Wake for calls» ausgeschaltet: diese Weckkennung aus allen Postfächern entfernen, nicht nur aus diesem Chat.
    if (typeof msg.vx === 'string' && VOIP_RE.test(msg.vx) && !ws.vxDone) {
      ws.vxDone = true; // die Suche über alle Räume höchstens einmal je Verbindung
      for (const r of rooms.values()) if (r.voip) for (const [a, s] of r.voip) if (s.t === msg.vx) { r.voip.delete(a); boxesDirty(); }
      send(ws, JSON.stringify({ type: 'vx-ok', t: msg.vx })); // genau diese Kennung ist abgemeldet
    }
    if (msg.v === null) { if (room.voip) room.voip.delete(ws.mbox); }
    else if (typeof msg.v === 'string' && VOIP_RE.test(msg.v)) {
      if (!room.voip) room.voip = new Map();
      if (room.voip.has(ws.mbox) || room.voip.size < MBOX_ROOM_BOXES) room.voip.set(ws.mbox, { t: msg.v, dev: msg.vd === true, at: Date.now(), nb: msg.vb === APNS_BUNDLE });
    }
    if (msg.p === null) { if (room.push) room.push.delete(ws.mbox); }
    else if (msg.p !== undefined) {
      const ep = cleanEndpoint(msg.p);
      if (!ep) { send(ws, '{"type":"push-bad"}'); return deliver(ws, room); } // z. B. Firefox: nicht unterstützt
      if (!room.push) room.push = new Map();
      if (room.push.has(ws.mbox) || room.push.size < MBOX_ROOM_BOXES) room.push.set(ws.mbox, { ep, at: Date.now() });
    }
    boxesDirty();
    return deliver(ws, room);
  }

  if (msg.type === 'mbox-off') {
    // Die Gruppe zieht um: Push- und Weckadressen dieses Geräts im alten Raum entfernen, damit dort
    // niemand (auch kein entferntes Mitglied) das Gerät weiter wecken kann. Postfach-Inhalt bleibt bis zum Ablauf.
    const room = ws.room && ws.mbox && rooms.get(ws.room);
    if (!room) return;
    for (const m of [room.push, room.voip, room.apn]) if (m && m.delete(ws.mbox)) boxesDirty();
    return send(ws, '{"type":"mbox-off-ok"}'); // bestätigt: das Gerät darf den gelöschten Chat vergessen
  }

  if (msg.type === 'drop') {
    // Ein Teilnehmer legt eine verschlüsselte Nachricht für ein abwesendes Gerät ab.
    if (!ws.room || typeof msg.to !== 'string' || !HEX64.test(msg.to)) return ws.close(CLOSE.BAD, 'bad drop');
    const data = cleanData(msg.data);
    if (!data || data.t !== 'off') return ws.close(CLOSE.BAD, 'bad drop');
    const room = rooms.get(ws.room);
    if (!room) return;
    const now = Date.now();
    expireMbox(room, now);
    const d = JSON.stringify(data); // nur geprüfte flache Strings
    const n = d.length;
    if (!room.mbox) { room.mbox = new Map(); room.mboxBytes = 0; }
    let q = room.mbox.get(msg.to);
    if (!q) {
      if (room.mbox.size >= MBOX_ROOM_BOXES) return send(ws, '{"type":"drop-full"}');
      q = [];
      q.bytes = 0;
      room.mbox.set(msg.to, q);
    }
    // Je Netz und Stunde nur begrenzt viele Bytes: Wer das Postfach füllen will, braucht viele Netze und viel Zeit.
    const nk = ws.net || netOf(ws.ip);
    const nb = mboxNet.get(nk);
    const used = nb && now - nb[1] < 3600000 ? nb[0] : 0;
    if (!(isLoopback(ws.ip) && !TRUST_PROXY) && used + n > (nk === 'tor' ? MBOX_ONION_BYTES_HOUR : MBOX_NET_BYTES_HOUR)) { if (!q.length) room.mbox.delete(msg.to); return send(ws, '{"type":"drop-full"}'); }
    if (mboxTotal + n > MBOX_TOTAL_BYTES) {
      makeMboxRoom(n, room);
      // Das Platzschaffen kann gerade dieses Postfach geleert und abgehängt haben: wieder eintragen,
      // sonst landet der Umschlag in einem Array, das niemand mehr ausliefert oder speichert.
      if (!room.mbox) { room.mbox = new Map(); room.mboxBytes = 0; }
      if (room.mbox.get(msg.to) !== q) room.mbox.set(msg.to, q);
    }
    if (q.length >= MBOX_MAX_ITEMS || q.bytes + n > MBOX_MAX_BYTES || room.mboxBytes + n > MBOX_ROOM_BYTES || mboxTotal + n > MBOX_TOTAL_BYTES) {
      if (!q.length) room.mbox.delete(msg.to);
      return send(ws, '{"type":"drop-full"}');
    }
    q.push({ id: crypto.randomBytes(16).toString('hex'), at: now, x: now + keepDays(msg.keep, n, typeof msg.big === 'boolean' ? msg.big : undefined) * DAY_MS, d, n });
    boxesDirty();
    q.bytes += n;
    room.mboxBytes += n;
    mboxTotal += n;
    mboxRooms.add(room);
    // Erst eine gelungene Ablage zählt gegen das Netz-Kontingent.
    if (nb && now - nb[1] < 3600000) nb[0] += n; else mboxNet.set(nk, [n, now]);
    let online = false;
    for (const peer of room.peers.values()) if (peer.mbox === msg.to) { online = true; deliver(peer, room); }
    if (!online && !(msg.call === true && voipTo(room, msg.to, typeof msg.w === 'string' && /^[0-9a-f]{32}$/.test(msg.w) ? msg.w : null))) pushTo(room, msg.to);
    return;
  }

  if (msg.type === 'ringcancel') {
    if (!ws.room || typeof msg.to !== 'string' || !HEX64.test(msg.to)) return ws.close(CLOSE.BAD, 'bad');
    const room = rooms.get(ws.room);
    // Nur wer die Kennung des Anrufs kennt (der Anrufer), kann dessen Weckruf abbrechen.
    if (room && typeof msg.w === 'string' && /^[0-9a-f]{32}$/.test(msg.w)) voipCancel(room, msg.to, msg.w);
    return;
  }

  if (msg.type === 'mbox-ack') {
    if (!ws.room || !ws.mbox || !Array.isArray(msg.ids) || msg.ids.length > 1000) return ws.close(CLOSE.BAD, 'bad ack');
    const room = rooms.get(ws.room);
    if (!room || !room.mbox) { ws.inflight = 0; return; }
    const q = room.mbox.get(ws.mbox);
    if (q) {
      const ids = new Set(msg.ids.filter((x) => typeof x === 'string' && ID_RE.test(x)));
      for (let i = q.length - 1; i >= 0; i--) {
        if (ids.has(q[i].id)) { q.bytes -= q[i].n; room.mboxBytes -= q[i].n; mboxTotal -= q[i].n; q.splice(i, 1); boxesDirty(); }
      }
      if (!q.length) room.mbox.delete(ws.mbox);
    }
    ws.inflight = 0;
    return deliver(ws, room);
  }

  if (msg.type === 'relay') {
    if (!ws.room) return;
    const data = cleanData(msg.data);
    if (!data || data.t === 'off') return ws.close(CLOSE.BAD, 'bad data');
    const room = rooms.get(ws.room);
    if (!room) return;
    const out = JSON.stringify({ type: 'relay', from: ws.id, data }); // nur geprüfte flache Strings
    if (msg.to === '*') {
      for (const [id, peer] of room.peers) if (id !== ws.id) send(peer, out);
    } else if (typeof msg.to === 'string' && ID_RE.test(msg.to)) {
      const peer = room.peers.get(msg.to);
      if (peer) send(peer, out);
    }
    return;
  }
  ws.close(CLOSE.BAD, 'unknown');
}

wss.on('connection', (ws, req) => {
  ws.id = crypto.randomBytes(16).toString('hex');
  ws.room = null;
  ws.alive = true;
  ws.tokens = RATE_BURST;
  ws.last = Date.now();
  ws.ip = remoteIp(req);
  ipCount.set(ws.ip, (ipCount.get(ws.ip) || 0) + 1);
  ws.net = netOf(ws.ip);
  if (ws.ip.endsWith('::/64')) netCount.set(ws.net, (netCount.get(ws.net) || 0) + 1);
  ws.joinTimer = setTimeout(() => { if (!ws.room) ws.close(CLOSE.JOIN_TIMEOUT, 'join timeout'); }, JOIN_TIMEOUT_MS);

  ws.on('pong', () => { ws.alive = true; });
  ws.on('message', (raw, isBinary) => {
    try { handleMessage(ws, raw, isBinary); } catch { try { ws.terminate(); } catch {} }
  });
  const cleanup = () => {
    if (ws.cleaned) return;
    ws.cleaned = true;
    clearTimeout(ws.joinTimer);
    leave(ws);
    const n = (ipCount.get(ws.ip) || 1) - 1;
    if (n <= 0) ipCount.delete(ws.ip); else ipCount.set(ws.ip, n);
    if (ws.ip.endsWith('::/64')) { const m = (netCount.get(ws.net) || 1) - 1; if (m <= 0) netCount.delete(ws.net); else netCount.set(ws.net, m); }
  };
  ws.on('close', cleanup);
  ws.on('error', cleanup);
});

const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.alive) { ws.terminate(); continue; }
    ws.alive = false;
    try { ws.ping(); } catch {}
  }
}, HEARTBEAT_MS);
wss.on('close', () => clearInterval(heartbeat));

// Fehler einer einzelnen Anfrage betreffen nur diese Anfrage (WebSocket-Nachrichten sind oben schon so abgesichert).
{
  const handle = server.listeners('request')[0];
  server.removeAllListeners('request');
  server.on('request', (req, res) => {
    try { handle(req, res); } catch (err) {
      console.error('Fehler bei einer Anfrage:', err && err.message);
      try { if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end(); } catch {}
    }
  });
}

// Beim Beenden (Deploy, Neustart) Räume und Postfächer sofort sichern.
function saveAll() {
  try { saveLive(); } catch {}
  try { saveBoxes(); } catch {}
  if (saveTimer || saving || [...rooms.values()].some(persisted)) {
    clearTimeout(saveTimer);
    let fd = null;
    try {
      fs.mkdirSync(path.dirname(ROOMS_FILE), { recursive: true, mode: 0o700 });
      fd = fs.openSync(ROOMS_FILE + '.tmp', 'w', 0o600);
      writeRooms(fd);
      fs.closeSync(fd); fd = null;
      fs.renameSync(ROOMS_FILE + '.tmp', ROOMS_FILE);
    } catch (err) {
      console.error('Räume beim Beenden nicht gespeichert:', err && (err.code || err.message));
      if (fd !== null) try { fs.closeSync(fd); } catch {}
    }
  }
}
for (const sig of ['SIGTERM', 'SIGINT']) process.once(sig, () => { saveAll(); process.exit(0); });

// Unerwarteter Fehler ausserhalb einer Anfrage: Der Zustand ist dann nicht mehr verlässlich.
// Sichern und beenden; systemd startet den Dienst nach 2 s neu (Restart=always), die Chats verbinden sich selbst wieder.
let dying = false;
process.on('uncaughtException', (err) => {
  console.error('Unerwarteter Fehler, Neustart:', err && err.stack ? err.stack.split('\n').slice(0, 3).join(' | ') : err);
  if (dying) process.exit(1);
  dying = true;
  saveAll();
  process.exit(1);
});
// Abgelehnte Promises gehören hier zu einzelnen Anfragen (Push, TURN, Dateien): protokollieren, weiterlaufen.
process.on('unhandledRejection', (err) => { console.error('Unbehandelte Ablehnung:', err && err.message); });

if (ONION_PORT) {
  const onionServer = http.createServer(server.listeners('request')[0]);
  onionServer.headersTimeout = server.headersTimeout;
  onionServer.requestTimeout = server.requestTimeout;
  onionServer.keepAliveTimeout = server.keepAliveTimeout;
  onionServer.on('upgrade', (req, socket, head) => server.emit('upgrade', req, socket, head));
  onionServer.listen(ONION_PORT, '127.0.0.1');
}
server.listen(PORT, HOST, () => {
  console.log(`Tikho by SIERRASIX läuft auf http://${HOST}:${PORT}` + (ALLOWED_ORIGINS.length ? ` für ${ALLOWED_ORIGINS.join(', ')}` : ' (Entwicklungsmodus)'));
});
