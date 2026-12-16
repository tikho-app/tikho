'use strict';
// Kopiert ../public nach www und setzt eine strenge CSP als <meta>, weil in der App kein Server
// die Header liefert. Verbindungen nur zum CIPHER-Server.
const fs = require('fs');
const path = require('path');
const src = path.join(__dirname, '..', 'public');
const out = path.join(__dirname, 'www');
fs.rmSync(out, { recursive: true, force: true });
fs.cpSync(src, out, { recursive: true });
const csp = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self' blob:",
  "media-src blob:",
  'connect-src wss://app.tikho.app',
  "base-uri 'none'",
  "form-action 'none'",
  "frame-src 'self'",
  "manifest-src 'self'",
  "worker-src 'none'",
].join('; ');
const idx = path.join(out, 'index.html');
let html = fs.readFileSync(idx, 'utf8');
if (!html.includes('<meta charset="utf-8">')) throw new Error('index.html: charset-Zeile nicht gefunden');
html = html.replace('<meta charset="utf-8">', '<meta charset="utf-8">\n  <meta http-equiv="Content-Security-Policy" content="' + csp + '">');
// Version in der App sichtbar machen (Einstellungen): Marketing-Version und Build-Nummer aus dem Xcode-Projekt
const pbx = fs.readFileSync(path.join(__dirname, 'ios', 'App', 'App.xcodeproj', 'project.pbxproj'), 'utf8');
const mv = (pbx.match(/MARKETING_VERSION = ([^;]+);/) || [])[1] || '?';
const want = fs.readFileSync(path.join(__dirname, '..', 'VERSION'), 'utf8').trim();
if (mv !== want) throw new Error('Version im Xcode-Projekt (' + mv + ') passt nicht zu VERSION (' + want + ')');
const bn = (pbx.match(/CURRENT_PROJECT_VERSION = ([^;]+);/) || [])[1] || '?';
const vre = /<meta name="tikho-version" content="[^"]*">/;
if (!vre.test(html)) throw new Error('index.html: Versionszeile nicht gefunden');
html = html.replace(vre, '<meta name="tikho-version" content="' + mv + ' (Build ' + bn + ') · iPhone">');
fs.writeFileSync(idx, html);
fs.rmSync(path.join(out, 'app', 'manifest.webmanifest'), { force: true });
console.log('www gebaut');
