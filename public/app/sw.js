// Tikho by SIERRASIX: Service Worker nur für Benachrichtigungen.
// Er fängt keine Anfragen ab (kein fetch-Handler) und speichert nichts. Ein Push ist leer:
// Er enthält weder Inhalt noch Absender, also zeigt das Telefon nur «New message».
'use strict';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('push', (e) => {
  e.waitUntil(self.registration.showNotification('Tikho', {
    body: 'New message',
    tag: 'cipher-new',
    renotify: true,
    icon: '/brand/icon-192.png',
    badge: '/brand/icon-192.png',
  }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
    for (const c of list) if (new URL(c.url).pathname.startsWith('/app/') && 'focus' in c) return c.focus();
    return self.clients.openWindow('/app/');
  }));
});
