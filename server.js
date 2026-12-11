'use strict';

// StayFilled: keeps a visitor's place in a form, including the one-time code field.
//
// Two namespaces:
//   /v1/*       the paid surface. When RAPIDAPI_PROXY_SECRET is set, every call must
//               carry X-RapidAPI-Proxy-Secret with that value (i.e. it must come
//               through the RapidAPI gateway).
//   /demo/v1/*  the same handlers, open, short TTL, tight per-IP limit, so the demo
//               page on this host can work without a key.
//
// The service stores only ciphertext produced in the browser (AES-GCM, key kept in
// the browser). It never sees field values. State lives in memory with a TTL and is
// lost when the free host sleeps or restarts; that is stated in the public text.

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.PORT || 8080);
const PROXY_SECRET = process.env.RAPIDAPI_PROXY_SECRET || '';
const PAID_TTL_MS = Math.max(60, Number(process.env.STATE_TTL_SECONDS || 1800)) * 1000;
const DEMO_TTL_MS = 10 * 60 * 1000;
const MAX_BLOB_BYTES = 8 * 1024;
const MAX_BODY_BYTES = 16 * 1024;
const MAX_SESSIONS = 20000;
const PUBLIC_DIR = __dirname;
const STARTED_AT = Date.now();

const store = new Map(); // `${scope}:${id}` -> {blob, iv, saved_at, expires_at}

function sweep() {
  const t = Date.now();
  for (const [k, v] of store) if (v.expires_at <= t) store.delete(k);
}
const sweeper = setInterval(sweep, 60 * 1000);
sweeper.unref();

function evictOldest() {
  if (store.size <= MAX_SESSIONS) return;
  const entries = [...store.entries()].sort((a, b) => a[1].saved_at - b[1].saved_at);
  for (let i = 0; i < entries.length - MAX_SESSIONS; i += 1) store.delete(entries[i][0]);
}

const buckets = new Map(); // ip -> {count, reset}
function rateLimited(ip, limit) {
  const t = Date.now();
  const b = buckets.get(ip);
  if (!b || b.reset <= t) {
    buckets.set(ip, { count: 1, reset: t + 60000 });
    return false;
  }
  b.count += 1;
  return b.count > limit;
}
const bucketSweeper = setInterval(() => {
  const t = Date.now();
  for (const [k, v] of buckets) if (v.reset <= t) buckets.delete(k);
}, 60 * 1000);
bucketSweeper.unref();

function send(res, status, body, extraHeaders) {
  const headers = Object.assign(
    {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,PUT,POST,DELETE,OPTIONS',
      'access-control-allow-headers': 'content-type,x-rapidapi-key,x-rapidapi-host,x-rapidapi-proxy-secret',
      'access-control-max-age': '600',
      'x-content-type-options': 'nosniff',
    },
    extraHeaders || {}
  );
  const payload = typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, headers);
  res.end(payload);
}

function ok(res, data, status) {
  send(res, status || 200, { success: true, data, error: null });
}

function fail(res, status, code, message) {
  send(res, status, { success: false, data: null, error: { code, message } });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('body too large'), { status: 413, code: 'BODY_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function isBase64(s, maxBytes) {
  if (typeof s !== 'string' || s.length === 0) return false;
  if (!/^[A-Za-z0-9+/=]+$/.test(s)) return false;
  const bytes = Buffer.from(s, 'base64');
  if (bytes.length === 0 || bytes.length > maxBytes) return false;
  return true;
}

const SESSION_RE = /^[a-f0-9]{32}$/;

function contentType(file) {
  if (file.endsWith('.html')) return 'text/html; charset=utf-8';
  if (file.endsWith('.js')) return 'application/javascript; charset=utf-8';
  if (file.endsWith('.css')) return 'text/css; charset=utf-8';
  if (file.endsWith('.json')) return 'application/json; charset=utf-8';
  if (file.endsWith('.svg')) return 'image/svg+xml';
  return 'text/plain; charset=utf-8';
}

function serveFile(res, file) {
  const full = path.join(PUBLIC_DIR, file);
  if (!full.startsWith(PUBLIC_DIR)) return fail(res, 404, 'NOT_FOUND', 'Not found');
  fs.readFile(full, (err, data) => {
    if (err) return fail(res, 404, 'NOT_FOUND', 'Not found');
    res.writeHead(200, {
      'content-type': contentType(full),
      'cache-control': file.endsWith('.html') ? 'no-store' : 'public, max-age=300',
      'access-control-allow-origin': '*',
      'x-content-type-options': 'nosniff',
    });
    res.end(data);
  });
}

async function handleApi(req, res, scope, rest, ip) {
  const ttl = scope === 'demo' ? DEMO_TTL_MS : PAID_TTL_MS;
  const limit = scope === 'demo' ? 60 : 600;
  if (rateLimited(`${scope}:${ip}`, limit)) {
    return fail(res, 429, 'RATE_LIMITED', 'Too many requests from this address. Try again in a minute.');
  }

  // POST /sessions
  if (rest === '/sessions' && req.method === 'POST') {
    const id = crypto.randomBytes(16).toString('hex');
    const expiresAt = Date.now() + ttl;
    store.set(`${scope}:${id}`, { blob: null, iv: null, saved_at: null, expires_at: expiresAt });
    evictOldest();
    return ok(res, { session_id: id, ttl_seconds: Math.round(ttl / 1000), expires_at: new Date(expiresAt).toISOString() }, 201);
  }

  const m = rest.match(/^\/sessions\/([a-f0-9]{32})(\/state)?$/);
  if (!m) return fail(res, 404, 'NOT_FOUND', 'Unknown path. See /demo for the endpoint list.');
  const id = m[1];
  const key = `${scope}:${id}`;

  if (!m[2]) {
    // DELETE /sessions/:id
    if (req.method === 'DELETE') {
      store.delete(key);
      return ok(res, { deleted: true });
    }
    return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Use DELETE on this path.');
  }

  const entry = store.get(key);
  const alive = entry && entry.expires_at > Date.now();

  if (req.method === 'PUT') {
    let body;
    try {
      body = JSON.parse((await readBody(req)) || '{}');
    } catch (err) {
      if (err.status === 413) return fail(res, 413, 'BODY_TOO_LARGE', 'Request body over 16 KB.');
      return fail(res, 400, 'BAD_JSON', 'Body must be JSON.');
    }
    if (!isBase64(body.blob, MAX_BLOB_BYTES)) {
      return fail(res, 400, 'BAD_BLOB', 'blob must be base64 ciphertext of at most 8192 bytes.');
    }
    if (!isBase64(body.iv, 32)) {
      return fail(res, 400, 'BAD_IV', 'iv must be base64 of at most 32 bytes.');
    }
    const now = Date.now();
    const expiresAt = now + ttl;
    store.set(key, { blob: body.blob, iv: body.iv, saved_at: now, expires_at: expiresAt });
    evictOldest();
    return ok(res, {
      saved_at: new Date(now).toISOString(),
      expires_at: new Date(expiresAt).toISOString(),
      bytes: Buffer.from(body.blob, 'base64').length,
    });
  }

  if (req.method === 'GET') {
    if (!alive || !entry.blob) return fail(res, 404, 'NOT_FOUND', 'No saved state for this session (never written, expired, or the host restarted).');
    entry.expires_at = Date.now() + ttl; // reading extends the window
    return ok(res, {
      blob: entry.blob,
      iv: entry.iv,
      saved_at: new Date(entry.saved_at).toISOString(),
      expires_at: new Date(entry.expires_at).toISOString(),
    });
  }

  return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Use GET, PUT or DELETE.');
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || 'unknown';

  if (req.method === 'OPTIONS') return send(res, 204, '');

  try {
    if (url.pathname === '/health') {
      sweep();
      return ok(res, {
        ok: true,
        uptime_seconds: Math.round((Date.now() - STARTED_AT) / 1000),
        sessions_in_memory: store.size,
        paid_gateway_gated: Boolean(PROXY_SECRET),
        paid_ttl_seconds: Math.round(PAID_TTL_MS / 1000),
        demo_ttl_seconds: Math.round(DEMO_TTL_MS / 1000),
        max_blob_bytes: MAX_BLOB_BYTES,
      });
    }

    if (url.pathname === '/' || url.pathname === '/index.html') return serveFile(res, 'index.html');
    if (url.pathname === '/demo' || url.pathname === '/demo/') return serveFile(res, 'demo.html');
    if (url.pathname === '/keep.js') return serveFile(res, 'keep.js');

    let scope = null;
    let rest = '';
    if (url.pathname.startsWith('/v1/')) {
      scope = 'paid';
      rest = url.pathname.slice('/v1'.length);
    } else if (url.pathname.startsWith('/demo/v1/')) {
      scope = 'demo';
      rest = url.pathname.slice('/demo/v1'.length);
    }

    if (scope) {
      if (scope === 'paid' && PROXY_SECRET) {
        const given = req.headers['x-rapidapi-proxy-secret'];
        if (given !== PROXY_SECRET) {
          return fail(res, 401, 'UNAUTHORIZED', 'This endpoint is served through the RapidAPI gateway only.');
        }
      }
      return await handleApi(req, res, scope, rest, ip);
    }

    return fail(res, 404, 'NOT_FOUND', 'Unknown path. Try /demo.');
  } catch (err) {
    return fail(res, 500, 'INTERNAL', 'Unexpected error.');
  }
});

if (require.main === module) {
  server.listen(PORT, () => {
    // eslint-disable-next-line no-console
    console.log(`StayFilled listening on ${PORT} (gateway gated: ${Boolean(PROXY_SECRET)})`);
  });
}

module.exports = { server, store };
