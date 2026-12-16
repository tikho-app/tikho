'use strict';
// Läuft als allererstes Skript: das Raumgeheimnis sofort aus Adresszeile und Verlauf
// nehmen, bevor irgendetwas anderes geladen wird.
(() => {
  const frag = location.hash.slice(1);
  if (frag) {
    try { history.replaceState(null, '', location.pathname); } catch {}
    Object.defineProperty(window, '__sxFrag', { value: frag, configurable: true });
  }
})();
