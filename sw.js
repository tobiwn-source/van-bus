/* Service Worker der verschlüsselten Web-App: gibt der Seite die entschlüsselten Dateien, die im Gerät liegen. Ist noch nichts da, kommt die Eingangsseite mit dem Passwortfeld.
 * Gibt es im Netz eine neue Fassung, lädt er sie im Hintergrund; sie gilt ab dem nächsten Öffnen. Hat sich das Passwort geändert, wirft er alles weg. */
importScripts('tor.js');
const OFFEN = ['index.html', 'seite.js', 'tor.js', 'manifest.webmanifest', 'icon.svg', 'icon-192.png', 'icon-512.png', 'icon-maskable-512.png'], TOR = 'vanbus-tor', wo = (p) => new URL(p, self.registration.scope).href;
self.addEventListener('install', (e) => { e.waitUntil(caches.open(TOR).then(c => Promise.all(OFFEN.map(p => fetch(wo(p), { cache: 'no-cache' }).then(r => { if (!r.ok) throw new Error(p); return c.put(wo(p), r); })))).then(() => self.skipWaiting())); });
self.addEventListener('activate', (e) => { e.waitUntil(self.clients.claim()); });
const netz = (p, req) => fetch(req || wo(p)).catch(async () => (await caches.match(wo(p || 'index.html'))) || Response.error());

/* Was beim Abmelden gerade noch lief, darf nichts zurücklassen, auch keinen leeren Vorrat: nach jedem Ablegen nachsehen, ob die Fassung noch gilt */
const pruefe = async (a) => { try { if (!(await Tor.gilt(a.stand))) await caches.delete(Tor.lager(a.stand)); } catch (e) {} };
async function datei(a, x, c) {
  c = c || await caches.open(Tor.lager(a.stand)); const da = await c.match(wo(x.p)); if (da) return da;
  try { const r = Tor.antwort(await Tor.hole(a.ck, x), x); await c.put(wo(x.p), r.clone()); return r; } finally { await pruefe(a); }
}
/* was zum Start nicht nötig war, nach und nach holen: danach geht alles ohne Internet */
async function fuelle(a) {
  const c = await caches.open(Tor.lager(a.stand));
  try { for (const x of a.liste) if (!(await c.match(wo(x.p)))) { if (!(await Tor.gilt(a.stand))) return; await datei(a, x, c); } }      // inzwischen abgemeldet: aufhören, nichts mehr ablegen
  finally { await pruefe(a); }
}
/* an alle offenen Seiten; die gerade ladende (id) gibt es erst, wenn sie so weit ist, darauf wartet clients.get */
async function sagen(was, id) { const c = id ? await self.clients.get(id) : null; if (c) c.postMessage(was); for (const x of await self.clients.matchAll()) if (!c || x.id !== c.id) x.postMessage(was); }
let laeuft = null;                                               // es lädt immer nur einer
async function nachsehen(a, id) {
  const r = await fetch(wo('kopf.json'), { cache: 'no-store' }); if (!r.ok) return; const kopf = await r.json();
  if (kopf.x !== a.x) {                                          // neues Passwort. Hat sich das Gerät inzwischen damit angemeldet, bleibt es dabei
    const j = await Tor.lies('aktiv'); if (j && j.x === kopf.x) return;
    await Tor.abmelden(); await sagen('gesperrt', id); if (!(await Tor.lies('aktiv'))) await Tor.raeumeAuf([]); return;
  }
  while (laeuft) await laeuft.catch(() => {});
  laeuft = (async () => {
    const neu = await Tor.lies('neu'); if (kopf.stand === a.stand) return fuelle(a); if (neu && neu.stand === kopf.stand) return fuelle(neu);
    const n = await Tor.lade(kopf, await Tor.lies('privat')); if (!(await Tor.merkeNeu(n))) { await pruefe(n); return; }      // währenddessen abgemeldet: nichts behalten
    await fuelle(n); await sagen('neu', id);
  })(); try { await laeuft; } finally { laeuft = null; }
}
async function start(e) {
  const w = await Tor.wechsle(), a = w.a; if (w.alt) await Tor.raeumeAuf([Tor.lager(a.stand)]);
  if (!a) return netz('index.html', e.request);
  const r = await datei(a, a.liste.find(x => x.p === 'index.html')); e.waitUntil(nachsehen(a, e.resultingClientId).catch(() => {})); return r;
}
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url), s = new URL(self.registration.scope); if (e.request.method !== 'GET' || u.origin !== s.origin || !u.pathname.startsWith(s.pathname)) return;
  const p = u.pathname.slice(s.pathname.length);
  if (e.request.mode === 'navigate' && (p === '' || p === 'index.html')) { if (u.search === '?abmelden') { e.respondWith(netz('index.html', e.request)); return; } e.respondWith(start(e).catch(() => netz('index.html', e.request))); return; }
  if (p === 'tor.js' || p === 'seite.js' || p === 'kopf.json' || p.startsWith('d/')) { if (p !== 'kopf.json' && !p.startsWith('d/')) e.respondWith(netz(p, e.request)); return; }
  e.respondWith((async () => { const a = await Tor.lies('aktiv'), x = a && a.liste.find(q => q.p === decodeURIComponent(p)); return x ? datei(a, x) : OFFEN.includes(p) ? netz(p, e.request) : new Response('', { status: 404 }); })().catch(() => Response.error()));
});
