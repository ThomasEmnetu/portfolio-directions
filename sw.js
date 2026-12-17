// Review-build decryptor. Every file of the published site is an AES-256-GCM blob under b/;
// this worker finds the blob for each request via the (also encrypted) manifest, decrypts it
// with the key the gate page stored in IndexedDB, and answers as if it were a normal static
// file. Without a key it steps aside and the network serves the gate (index.html / 404.html).
const SCOPE = new URL(self.registration.scope).pathname;
const PASS = new Set(['sw.js', 'gate.json', '404.html']);
const enc = new TextEncoder();
const dec = new TextDecoder();
const MIME = {
  html: 'text/html; charset=utf-8', htm: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8',
  mjs: 'text/javascript; charset=utf-8', cjs: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8',
  json: 'application/json; charset=utf-8', map: 'application/json; charset=utf-8', txt: 'text/plain; charset=utf-8',
  md: 'text/plain; charset=utf-8', xml: 'application/xml', csv: 'text/csv; charset=utf-8', vtt: 'text/vtt',
  svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp',
  avif: 'image/avif', ico: 'image/x-icon', ktx2: 'image/ktx2', woff: 'font/woff', woff2: 'font/woff2', ttf: 'font/ttf',
  otf: 'font/otf', mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime', mp3: 'audio/mpeg', wav: 'audio/wav',
  ogg: 'audio/ogg', m4a: 'audio/mp4', flac: 'audio/flac', glb: 'model/gltf-binary', gltf: 'model/gltf+json',
  wasm: 'application/wasm', pdf: 'application/pdf', webmanifest: 'application/manifest+json',
};

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('message', (e) => {
  if (e.data && (e.data.type === 'unlock' || e.data.type === 'lock')) reset();
});

// ---------- key + manifest ----------
function db() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open('review-gate', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function idb(mode, op) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const req = op(d.transaction('k', mode).objectStore('k'));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

let keyP = null;
let man = null;
let manAt = 0;
const CACHE_MAX = 160 * 1024 * 1024;
const cache = new Map(); // blob name -> { p: Promise<ArrayBuffer>, size } (LRU; helps media range requests)
let cacheBytes = 0;
function reset() { keyP = null; man = null; manAt = 0; cache.clear(); cacheBytes = 0; }

async function key() {
  if (!keyP) {
    keyP = idb('readonly', (s) => s.get('bits'))
      .then((bits) => (bits ? crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['decrypt']) : null))
      .catch(() => null);
  }
  const k = await keyP;
  if (!k) keyP = null;
  return k;
}

async function open(buf, aad, k) {
  const u8 = new Uint8Array(buf);
  let out = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u8.subarray(1, 13), additionalData: enc.encode(aad) }, k, u8.subarray(13));
  if (u8[0] & 1) out = await new Response(new Blob([out]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
  return out;
}

async function manifest(k, fresh) {
  if (man && !fresh && Date.now() - manAt < 60000) return man;
  try {
    const r = await fetch(`${SCOPE}b/manifest`, { cache: 'no-cache' });
    if (!r.ok) throw new Error(`manifest ${r.status}`);
    man = JSON.parse(dec.decode(await open(await r.arrayBuffer(), 'manifest', k)));
    manAt = Date.now();
  } catch (err) {
    if (err && err.name === 'OperationError') { // stored key no longer matches (passphrase rotated)
      await idb('readwrite', (s) => s.delete('bits')).catch(() => {});
      reset();
      return null;
    }
    if (!man) throw err;
  }
  return man;
}

function drop(name) {
  const hit = cache.get(name);
  if (!hit) return;
  cache.delete(name);
  cacheBytes -= hit.size;
}
function blob(rel, entry, k) {
  const [name, size] = entry;
  const hit = cache.get(name);
  if (hit) { cache.delete(name); cache.set(name, hit); return hit.p; }
  const p = fetch(`${SCOPE}b/${name.slice(0, 2)}/${name.slice(2)}`).then((r) => {
    if (!r.ok) throw new Error(`blob ${r.status}`);
    return r.arrayBuffer();
  }).then((buf) => open(buf, rel, k));
  if (size <= 32 * 1024 * 1024) {
    cache.set(name, { p, size });
    cacheBytes += size;
    p.catch(() => drop(name));
    for (const n of cache.keys()) {
      if (cacheBytes <= CACHE_MAX) break;
      drop(n);
    }
  }
  return p;
}

// ---------- routing (mirrors resolveInDist in hub/server.mjs) ----------
function resolve(files, rel, navigate) {
  const has = (p) => Object.prototype.hasOwnProperty.call(files, p);
  if (rel === '' || rel.endsWith('/')) {
    if (has(`${rel}index.html`)) return { path: `${rel}index.html` };
  } else {
    if (has(rel)) return { path: rel };
    const last = rel.slice(rel.lastIndexOf('/') + 1);
    if (!last.includes('.')) {
      if (has(`${rel}/index.html`)) return { redirect: true };
      if (has(`${rel}.html`)) return { path: `${rel}.html` };
    }
  }
  const seg = rel.split('/');
  const slug = /^\d\d-[\w-]+$/.test(seg[0]) ? seg[0] : null;
  if (!slug || !has(`${slug}/index.html`)) return null;
  const last = seg[seg.length - 1];
  if (navigate || !last.includes('.')) {
    if (has(`${slug}/404.html`)) return { path: `${slug}/404.html`, status: 404 }; // as on GitHub Pages
    return { path: `${slug}/index.html` }; // SPA fallback, only for a build without a 404.html
  }
  for (let i = 2; i < seg.length; i++) { // asset requested relative to a deep SPA URL
    const p = `${slug}/${seg.slice(i).join('/')}`;
    if (has(p)) return { path: p };
  }
  return null;
}

function respond(req, buf, type, status = 200) {
  const size = buf.byteLength;
  const headers = { 'Content-Type': type, 'Accept-Ranges': 'bytes', 'X-Content-Type-Options': 'nosniff' };
  const m = status === 200 && /^bytes=(\d*)-(\d*)$/.exec(req.headers.get('range') || '');
  if (m && (m[1] !== '' || m[2] !== '')) {
    let start = m[1] === '' ? null : Number(m[1]);
    let end = m[2] === '' ? null : Number(m[2]);
    if (start === null) { start = Math.max(0, size - end); end = size - 1; }
    if (end === null || end >= size) end = size - 1;
    if (start > end || start >= size) return new Response(null, { status: 416, headers: { 'Content-Range': `bytes */${size}` } });
    return new Response(req.method === 'HEAD' ? null : buf.slice(start, end + 1), {
      status: 206, headers: { ...headers, 'Content-Range': `bytes ${start}-${end}/${size}`, 'Content-Length': String(end - start + 1) },
    });
  }
  return new Response(req.method === 'HEAD' ? null : buf, { status, headers: { ...headers, 'Content-Length': String(size) } });
}

function page(status, title, body) {
  return new Response(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title>
<style>:root{color-scheme:dark}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0b0c;color:#e8e8ea;font:15px/1.6 ui-sans-serif,system-ui,-apple-system,sans-serif}main{max-width:460px;padding:32px}h1{font-size:22px;font-weight:600;margin:0 0 8px}p{color:#a1a1a8;margin:0 0 16px}a{color:#e8e8ea}</style>
<main><h1>${title}</h1><p>${body}</p><p><a href="${SCOPE}">All directions</a></p></main>`, { status, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}

async function handle(req, url, rel) {
  if (rel === '__lock') {
    await idb('readwrite', (s) => s.delete('bits')).catch(() => {});
    reset();
    return Response.redirect(SCOPE, 302);
  }
  const k = await key();
  if (!k) return fetch(req);
  const navigate = req.mode === 'navigate';
  let m;
  try { m = await manifest(k, navigate); } catch {
    return navigate ? page(503, 'Could not load the review build', 'The request for the site manifest failed. Check your connection and reload.') : new Response(null, { status: 503 });
  }
  if (!m) return fetch(req);
  const hit = resolve(m.files, rel, navigate);
  if (hit && hit.redirect) return Response.redirect(`${url.origin}${url.pathname}/${url.search}`, 301);
  if (!hit) return navigate ? page(404, 'Not found', 'Nothing is published at this address.') : new Response(null, { status: 404 });
  try {
    const buf = await blob(hit.path, m.files[hit.path], k);
    const ext = hit.path.slice(hit.path.lastIndexOf('.') + 1).toLowerCase();
    return respond(req, buf, MIME[ext] || 'application/octet-stream', hit.status);
  } catch {
    man = null; // a newer deploy may have replaced this blob; the next request refetches the manifest
    return navigate ? page(502, 'This page failed to decrypt', 'A newer version may be deploying. Reload in a minute.') : new Response(null, { status: 502 });
  }
}

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET' && req.method !== 'HEAD') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(SCOPE)) return;
  let rel;
  try { rel = decodeURIComponent(url.pathname.slice(SCOPE.length)); } catch { return; }
  if (PASS.has(rel) || rel.startsWith('b/')) return;
  e.respondWith(handle(req, url, rel));
});
