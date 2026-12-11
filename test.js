'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const path = require('node:path');

const PORT = 18100 + Math.floor(Math.random() * 400);
const SECRET = 'test-secret-123';
const BASE = `http://127.0.0.1:${PORT}`;

let child;

before(async () => {
  child = spawn(process.execPath, [path.join(__dirname, 'server.js')], {
    env: Object.assign({}, process.env, { PORT: String(PORT), RAPIDAPI_PROXY_SECRET: SECRET }),
    stdio: 'ignore',
  });
  for (let i = 0; i < 60; i += 1) {
    try {
      const r = await fetch(`${BASE}/health`);
      if (r.ok) return;
    } catch (err) {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('server did not start');
});

after(() => {
  if (child) child.kill();
});

function paid(pathname, options) {
  const opts = Object.assign({}, options);
  opts.headers = Object.assign({ 'x-rapidapi-proxy-secret': SECRET }, opts.headers || {});
  return fetch(`${BASE}${pathname}`, opts);
}

async function newSession() {
  const r = await paid('/v1/sessions', { method: 'POST', body: '{}' });
  assert.strictEqual(r.status, 201);
  const body = await r.json();
  assert.strictEqual(body.success, true);
  return body.data;
}

const blob = Buffer.from('{"name":"Amina","code":"1234"}').toString('base64');
const iv = Buffer.from('0123456789ab').toString('base64');

test('health reports the running configuration', async () => {
  const r = await fetch(`${BASE}/health`);
  assert.strictEqual(r.status, 200);
  const body = await r.json();
  assert.strictEqual(body.data.ok, true);
  assert.strictEqual(body.data.paid_gateway_gated, true);
  assert.strictEqual(body.data.max_blob_bytes, 8192);
});

test('paid surface refuses a call without the gateway secret', async () => {
  const r = await fetch(`${BASE}/v1/sessions`, { method: 'POST', body: '{}' });
  assert.strictEqual(r.status, 401);
  const body = await r.json();
  assert.strictEqual(body.error.code, 'UNAUTHORIZED');
});

test('paid surface refuses a wrong gateway secret', async () => {
  const r = await fetch(`${BASE}/v1/sessions`, { method: 'POST', body: '{}', headers: { 'x-rapidapi-proxy-secret': 'nope' } });
  assert.strictEqual(r.status, 401);
});

test('creates a session with a 32 character hex id', async () => {
  const data = await newSession();
  assert.match(data.session_id, /^[a-f0-9]{32}$/);
  assert.strictEqual(data.ttl_seconds, 1800);
  assert.ok(Date.parse(data.expires_at) > Date.now());
});

test('saves and reads back ciphertext unchanged', async () => {
  const { session_id: id } = await newSession();
  const put = await paid(`/v1/sessions/${id}/state`, { method: 'PUT', body: JSON.stringify({ blob, iv }) });
  assert.strictEqual(put.status, 200);
  const putBody = await put.json();
  assert.strictEqual(putBody.data.bytes, Buffer.from(blob, 'base64').length);

  const get = await paid(`/v1/sessions/${id}/state`);
  assert.strictEqual(get.status, 200);
  const getBody = await get.json();
  assert.strictEqual(getBody.data.blob, blob);
  assert.strictEqual(getBody.data.iv, iv);
});

test('unknown session reads as 404', async () => {
  const r = await paid('/v1/sessions/' + 'a'.repeat(32) + '/state');
  assert.strictEqual(r.status, 404);
  const body = await r.json();
  assert.strictEqual(body.error.code, 'NOT_FOUND');
});

test('a blob over 8 KB is refused', async () => {
  const { session_id: id } = await newSession();
  const big = Buffer.alloc(9000, 1).toString('base64');
  const r = await paid(`/v1/sessions/${id}/state`, { method: 'PUT', body: JSON.stringify({ blob: big, iv }) });
  assert.strictEqual(r.status, 400);
  const body = await r.json();
  assert.strictEqual(body.error.code, 'BAD_BLOB');
});

test('a bad iv is refused', async () => {
  const { session_id: id } = await newSession();
  const r = await paid(`/v1/sessions/${id}/state`, { method: 'PUT', body: JSON.stringify({ blob, iv: 'not base64!!' }) });
  assert.strictEqual(r.status, 400);
});

test('delete drops the state', async () => {
  const { session_id: id } = await newSession();
  await paid(`/v1/sessions/${id}/state`, { method: 'PUT', body: JSON.stringify({ blob, iv }) });
  const del = await paid(`/v1/sessions/${id}`, { method: 'DELETE' });
  assert.strictEqual(del.status, 200);
  const get = await paid(`/v1/sessions/${id}/state`);
  assert.strictEqual(get.status, 404);
});

test('the open demo namespace works without the gateway secret', async () => {
  const create = await fetch(`${BASE}/demo/v1/sessions`, { method: 'POST', body: '{}' });
  assert.strictEqual(create.status, 201);
  const { session_id: id } = (await create.json()).data;
  const put = await fetch(`${BASE}/demo/v1/sessions/${id}/state`, { method: 'PUT', body: JSON.stringify({ blob, iv }) });
  assert.strictEqual(put.status, 200);
  const get = await fetch(`${BASE}/demo/v1/sessions/${id}/state`);
  assert.strictEqual(get.status, 200);
  const body = await get.json();
  assert.strictEqual(body.data.blob, blob);
  // a demo session is not reachable from the paid namespace
  const cross = await paid(`/v1/sessions/${id}/state`);
  assert.strictEqual(cross.status, 404);
});

test('preflight is answered for cross-origin snippets', async () => {
  const r = await fetch(`${BASE}/v1/sessions`, { method: 'OPTIONS' });
  assert.strictEqual(r.status, 204);
  assert.strictEqual(r.headers.get('access-control-allow-origin'), '*');
  assert.match(r.headers.get('access-control-allow-headers') || '', /x-rapidapi-key/);
});

test('wrong method on the state path is refused', async () => {
  const { session_id: id } = await newSession();
  const r = await paid(`/v1/sessions/${id}/state`, { method: 'POST', body: '{}' });
  assert.strictEqual(r.status, 405);
});

test('serves the snippet and the demo page', async () => {
  const js = await fetch(`${BASE}/keep.js`);
  assert.strictEqual(js.status, 200);
  assert.match(js.headers.get('content-type') || '', /javascript/);
  const html = await fetch(`${BASE}/demo`);
  assert.strictEqual(html.status, 200);
  assert.match(html.headers.get('content-type') || '', /html/);
  const text = await html.text();
  assert.match(text, /one-time-code/);
});
