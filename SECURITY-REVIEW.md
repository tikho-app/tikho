# Tikho security review, December 2026

**Reviewed by:** SierraSix AG.
**Operator:** G6 Agency AG, Baar, Switzerland
**Version:** Tikho 1.0. The review covers the web app on app.tikho.app, the iPhone app (build 16), the server and the website as of 16 December 2026.
**Contact:** security@tikho.app

## Summary

We found no way to read other people's messages, to get into chats, rooms or offline mailboxes without an invitation, or to open the encrypted vault on a phone without its passphrase or Face ID. The cryptographic core held up in every test: the hybrid key exchange (X25519 and ML-KEM-1024), the Double Ratchet and the safety code.

Three findings rated high or medium were fixed during the review. Several smaller issues are still open. They are listed below without technical details. We will publish the details of each one once it is fixed.

## What we tested

**From the outside.** We tested tikho.app, app.tikho.app, the onion service and the old addresses, like an attacker without an account:

- TLS versions
- HTTP security headers and content security policy
- redirects
- HTTP methods
- path traversal
- access to source and configuration files
- WebSocket origin checks and malformed input
- connection limits per address

We kept the load low. No real user data was touched.

**The code.** We read the source code of the server, the web app, the cryptographic protocol and the iPhone app, looking for known classes of flaws:

- key derivation, replay, downgrade, identity changes
- access to rooms, tickets and mailboxes
- input validation, cross-site scripting, prototype pollution
- denial of service against memory, CPU and shared limits
- vault encryption, emergency erase, Face ID, iOS backups
- message passing between the app's frames, incoming calls, push notifications

Every finding in the code was confirmed with a test that runs the original code, either against a local server or in isolation.

## Results from the outside

| Check | Result |
|---|---|
| TLS | 1.2 and 1.3 only on tikho.app and app.tikho.app |
| Security headers and CSP | strict, separate for the website and the app |
| Source code, configuration, keys, source maps, backup files | not served |
| Path traversal | rejected |
| Methods other than GET and HEAD | rejected |
| Open redirects | none |
| WebSocket from a foreign or missing origin | rejected |
| Malformed or oversized WebSocket messages | connection closed cleanly |
| Connections per address | limited |
| Cookies | none |

Open, low: e-mail and DNS hardening for tikho.app (DMARC, CAA) and a `security.txt` file.

## Fixed during the review

| Severity | Finding | Fixed |
|---|---|---|
| High | Linking a new device: a server that intercepted the one-time link could find a matching 6-digit confirmation code and take over the chats being transferred. The code is now derived from secret key material of that connection. | 16 Dec 2026 |
| Medium | Call relay: a few networks could use up the hourly relay quota and block calls for everyone for an hour. Limits now apply per network and per chat, with separate pools for established chats, new chats and Tor. | 16 Dec 2026 |
| Medium | Emergency erase: in rare timing, a pending save could recreate parts of the encrypted vault while it was being deleted. Everything that writes to the vault now stops before the deletion starts. | 16 Dec 2026 (web), iPhone build 16 |
| Medium | A malformed offline message could block a mailbox for up to 30 days. | 16 Dec 2026 |
| Medium | Shared limits on the server (access keys, saved rooms) could be filled at low cost. | 16 Dec 2026 |
| Low | A memory leak in call push handling, invitations that could be extended past 10 minutes, and a second incoming call that interrupted a running one. | 16 Dec 2026 |
| Low | On iPhone, the vault was included in iCloud and computer backups. The app now excludes it; a check on a real device is still pending. | iPhone build 15 |

## Still open

| Severity | Area |
|---|---|
| High | Group administration: votes on admin actions can be influenced more than intended |
| Medium | Warnings after reconnecting are shown too often on iPhone, while a copied identity can go unnoticed after an app restart |
| Medium | Offline delivery depends on both devices having been online at the same time after a key change |
| Medium | Information that contacts receive about your devices |
| Medium | Key handling when linking devices and changing the passphrase |
| Low to medium | A chat member can disrupt push notifications and offline delivery for others in the same chat |
| Low | About ten smaller issues: display names, sender timestamps, traces after an emergency erase on iPhone, and server housekeeping |

Known limits of the design, such as what the server can see, are documented at https://tikho.app/technology.

## How to report a flaw

Write to security@tikho.app or use Contact support in the app. Please give us time to fix a flaw before you publish it.
