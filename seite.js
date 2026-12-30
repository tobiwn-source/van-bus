/* Eingangsseite der verschlüsselten Web-App: fragt einmal je Gerät nach dem Passwort. Danach bleibt der Schlüssel (nicht auslesbar) im Gerät, und die Seite öffnet sich von selbst, auch ohne Internet. */
(async function () {
  'use strict';
  const $ = (s) => document.querySelector(s), sag = (t, schlecht) => { $('#lage').textContent = t; $('#lage').className = schlecht ? 'schlecht' : ''; };
  const zeig = () => { $('#form').hidden = false; $('#wort').focus(); };
  const kopf = async () => { const r = await fetch('kopf.json', { cache: 'no-store' }); if (!r.ok) throw new Error('Der Server antwortet nicht.'); return r.json(); };
  const oeffne = async (k, privat) => { const a = await Tor.lade(k, privat, (t) => sag('Lädt … ' + Math.round(100 * t) + ' %')); await Tor.merke('privat', privat); await Tor.merke('aktiv', a); await Tor.vergiss('neu'); await Tor.raeumeAuf([Tor.lager(a.stand)]); sag('Öffnet …'); location.reload(); };
  const geht = 'serviceWorker' in navigator && 'indexedDB' in window && 'caches' in window && window.crypto && crypto.subtle && 'DecompressionStream' in window;
  if (!geht) { sag('Dieser Browser kann die App nicht öffnen. Nimm Chrome, am besten auf Android oder am PC.', true); return; }
  try {
    if (location.search === '?abmelden') { await Tor.abmelden(); history.replaceState(null, '', './'); sag('Abgemeldet. Auf diesem Gerät liegt nichts mehr.'); }
    await navigator.serviceWorker.register('sw.js'); await navigator.serviceWorker.ready;
    if (!navigator.serviceWorker.controller) await new Promise((r) => { navigator.serviceWorker.addEventListener('controllerchange', r, { once: true }); setTimeout(r, 3000); });
  } catch (e) { sag('Der Browser erlaubt der Seite keinen Speicher. Im privaten Fenster geht es nicht.', true); return; }
  /* schon angemeldet: Die Seite kam nur am Vorrat vorbei (Umschalt + Neu laden), oder der Vorrat fehlt. Dann mit dem gemerkten Schlüssel neu holen, ohne zu fragen */
  const privat = await Tor.lies('privat').catch(() => null);
  if (privat) {
    if (await Tor.lies('aktiv') && sessionStorage.getItem('tor') !== '1') { sessionStorage.setItem('tor', '1'); location.reload(); return; }
    sessionStorage.removeItem('tor'); sag('Lädt …');
    try { await oeffne(await kopf(), privat); return; } catch (e) { if (e.falsch) { await Tor.abmelden(); sag('Das Passwort wurde geändert. Bitte das neue eingeben.'); } else { sag('Kein Internet. Die App ist auf diesem Gerät nicht mehr vollständig, einmal mit Internet öffnen.', true); return; } }
  }
  zeig();
  $('#sehen').addEventListener('click', () => { const w = $('#wort'), an = w.type === 'password'; w.type = an ? 'text' : 'password'; $('#sehen').textContent = an ? 'verbergen' : 'anzeigen'; w.focus(); });
  $('#form').addEventListener('submit', async (ev) => {
    ev.preventDefault(); const w = $('#wort').value; if (!w.trim()) { sag('Bitte das Passwort eingeben.', true); return; }
    $('#auf').disabled = true; sag('Prüft …');
    try {
      const k = await kopf(), p = await Tor.schluessel(w, k); if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
      await oeffne(k, p);
    } catch (e) { $('#auf').disabled = false; sag(e.falsch ? 'Das Passwort stimmt nicht.' : navigator.onLine === false ? 'Kein Internet. Beim ersten Mal braucht es eins.' : (e.message || 'Das hat nicht geklappt.'), true); $('#wort').select(); }
  });
})();
