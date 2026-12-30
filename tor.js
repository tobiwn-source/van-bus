/* Verschlüsselte Web-App: gemeinsamer Teil für die Eingangsseite (seite.js), den Service Worker (sw.js) und die Prüfung in Node.
 * Verfahren: Aus dem Passwort entsteht (PBKDF2-SHA-256) ein privater Schlüssel auf der Kurve P-256. Gebaut wird nur mit dem öffentlichen Teil: Wer eine neue Fassung baut, braucht das Passwort nicht und erfährt es nicht.
 * Jede Fassung hat einen frischen Inhaltsschlüssel (AES-256-GCM), verpackt über ECDH und HKDF. Jede Datei ist gepackt (gzip) und einzeln verschlüsselt, ihr Name ist mit gesichert. */
(function (root) {
  'use strict';
  const C = root.crypto, S = C.subtle, enc = new TextEncoder(), dec = new TextDecoder();
  const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;      // Ordnung der Kurve P-256
  const b64 = (u) => { let s = ''; for (const x of new Uint8Array(u)) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
  const roh = (t) => Uint8Array.from(atob(t.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  /* „Aaa bbb“ gilt wie „aaa-bbb“: Handys schreiben den ersten Buchstaben gern groß */
  const glatt = (p) => String(p).normalize('NFC').trim().toLowerCase().replace(/[\s_\u2010-\u2015-]+/g, '-');
  /* Passwort -> privater Wert d (32 Byte); s = { salz, runden } */
  async function geheim(passwort, s) {
    const k = await S.importKey('raw', enc.encode(glatt(passwort)), 'PBKDF2', false, ['deriveBits']);
    let d = 0n; for (const x of new Uint8Array(await S.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: roh(s.salz), iterations: s.runden }, k, 384))) d = (d << 8n) | BigInt(x);
    return Uint8Array.from((d % (N - 1n) + 1n).toString(16).padStart(64, '0').match(/../g), x => parseInt(x, 16));
  }
  const EC = { name: 'ECDH', namedCurve: 'P-256' }, FALSCH = () => { const e = new Error('Das Passwort stimmt nicht.'); e.falsch = true; return e; };
  /* privater Schlüssel, nicht auslesbar: so bleibt er im Gerät gespeichert. Passt er nicht zum öffentlichen Teil, ist das Passwort falsch */
  async function schluessel(passwort, s) {
    const d = await geheim(passwort, s); try { return await S.importKey('jwk', { kty: 'EC', crv: 'P-256', x: s.x, y: s.y, d: b64(d), ext: false }, EC, false, ['deriveBits']); } catch (e) { throw FALSCH(); }
  }
  async function verpacker(gemeinsam, hs, wozu) { return S.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: roh(hs), info: enc.encode('van-bus webseite 1') }, await S.importKey('raw', gemeinsam, 'HKDF', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, wozu); }
  /* Inhaltsschlüssel dieser Fassung */
  async function auspacken(kopf, privat) {
    const e = await S.importKey('jwk', { kty: 'EC', crv: 'P-256', x: kopf.e.x, y: kopf.e.y }, EC, false, []), z = await S.deriveBits({ name: 'ECDH', public: e }, privat, 256);
    try { return await S.importKey('raw', await S.decrypt({ name: 'AES-GCM', iv: roh(kopf.iv) }, await verpacker(z, kopf.hs, ['decrypt']), roh(kopf.ck)), 'AES-GCM', false, ['decrypt']); } catch (x) { throw FALSCH(); }
  }
  const strom = async (u, wie) => new Uint8Array(await new Response(new Blob([u]).stream().pipeThrough(wie)).arrayBuffer());
  /* eine Datei: Eintrag { p: Pfad, t: Art, d: Name auf dem Server, iv, k: wird zum Start gebraucht } */
  const datei = async (ck, x, bytes) => strom(await S.decrypt({ name: 'AES-GCM', iv: roh(x.iv), additionalData: enc.encode(x.p) }, ck, bytes), new DecompressionStream('gzip'));
  const liste = async (ck, kopf, bytes) => JSON.parse(dec.decode(await datei(ck, Object.assign({ p: '' }, kopf.liste), bytes)));

  /* ---------- im Browser: was das Gerät sich merkt */
  const db = () => new Promise((ok, nein) => { const r = indexedDB.open('vanbus-tor', 1); r.onupgradeneeded = () => r.result.createObjectStore('x'); r.onsuccess = () => ok(r.result); r.onerror = () => nein(r.error); });
  const vorgang = async (art, fn) => { const d = await db(); try { return await new Promise((ok, nein) => { const t = d.transaction('x', art), r = fn(t.objectStore('x')); t.oncomplete = () => ok(r && r.result); t.onerror = t.onabort = () => nein(t.error); }); } finally { d.close(); } };
  const lies = (k) => vorgang('readonly', s => s.get(k)), merke = (k, v) => vorgang('readwrite', s => s.put(v, k)), vergiss = (k) => vorgang('readwrite', s => k ? s.delete(k) : s.clear());
  /* Liegt diese Fassung noch im Gerät, als gültige oder als vorgemerkte? Nach dem Abmelden nicht mehr */
  const gilt = async (stand) => { let ja = false; await vorgang('readonly', s => { for (const k of ['aktiv', 'neu']) { const g = s.get(k); g.onsuccess = () => { if (g.result && g.result.stand === stand) ja = true; }; } }); return ja; };
  /* Beim Öffnen: Die vorgemerkte Fassung wird die gültige, in einem Zug. Ein Abmelden im selben Augenblick lässt so nichts halb stehen. -> { a: was jetzt gilt, alt: Fassung davor } */
  const wechsle = async () => { const aus = {}; await vorgang('readwrite', s => { const a = s.get('aktiv'), n = s.get('neu'); n.onsuccess = () => { aus.a = a.result; if (a.result && n.result) { aus.a = n.result; aus.alt = a.result.stand; s.put(n.result, 'aktiv'); s.delete('neu'); } }; }); return aus; };
  /* Eine im Hintergrund geladene Fassung vormerken, aber nur, solange das Gerät mit demselben Passwort angemeldet ist: Das Laden darf ein Abmelden nicht überholen. -> ob sie vorgemerkt ist */
  const merkeNeu = async (n) => { let ja = false; await vorgang('readwrite', s => { const p = s.getKey('privat'), a = s.get('aktiv'); a.onsuccess = () => { if (p.result !== undefined && a.result && a.result.x === n.x && a.result.stand !== n.stand) { s.put(n, 'neu'); ja = true; } }; }); return ja; };
  const lager = (stand) => 'vanbus-app-' + stand;
  async function hole(ck, x) { const r = await fetch('d/' + x.d); if (!r.ok) throw new Error('Datei fehlt auf dem Server'); return datei(ck, x, await r.arrayBuffer()); }
  const antwort = (u, x) => new Response(u, { headers: { 'Content-Type': x.t, 'Content-Length': String(u.length), 'X-Content-Type-Options': 'nosniff' } });
  /* Fassung herunterladen, entschlüsseln und ablegen; erst nur, was zum Start gebraucht wird. -> { stand, x, ck, liste } */
  async function lade(kopf, privat, fortschritt) {
    const ck = await auspacken(kopf, privat), r = await fetch('d/' + kopf.liste.d); if (!r.ok) throw new Error('Der Server antwortet nicht vollständig.');
    const l = await liste(ck, kopf, await r.arrayBuffer()), c = await caches.open(lager(kopf.stand)), start = l.filter(x => x.k), alles = start.reduce((s, x) => s + x.n, 0); let da = 0;
    for (const x of start) { await c.put(new URL(x.p, root.registration ? root.registration.scope : root.location.href).href, antwort(await hole(ck, x), x)); da += x.n; if (fortschritt) fortschritt(da / alles); }
    return { stand: kopf.stand, x: kopf.x, ck, liste: l };
  }
  async function raeumeAuf(ausser) { for (const k of await caches.keys()) if (k.startsWith('vanbus-app-') && !ausser.includes(k)) await caches.delete(k); }
  async function abmelden() { await vergiss(); await raeumeAuf([]); }

  const T = { b64, roh, glatt, geheim, schluessel, verpacker, auspacken, datei, liste, strom, EC, lies, merke, vergiss, gilt, wechsle, merkeNeu, lager, hole, antwort, lade, raeumeAuf, abmelden };
  if (typeof module !== 'undefined' && module.exports) module.exports = T; else root.Tor = T;
})(typeof self !== 'undefined' ? self : globalThis);
