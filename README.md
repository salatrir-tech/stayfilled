# StayFilled

Keeps a visitor's place in a form, including the one-time code field, when the page
reloads or a phone throws the tab away.

Two pieces:

- `public/keep.js` — a small drop-in snippet that saves what was typed (browser copy
  plus, optionally, an encrypted copy on the service) and puts it back on load.
- `server.js` — a dependency-free Node service that stores that encrypted copy for a
  short time.

## Honest scope

What it does: saves the values the visitor typed into the fields you mark, restores
them on the next load, and keeps the code field saved the moment it reaches four
digits so an app switch cannot lose it.

What it does not do: it does not read SMS, WhatsApp or email; it does not invent a
code the visitor never typed; it does not verify codes; it is not a replacement for
your own server-side session. State lives in memory on the service and expires, so
it is a short-lived convenience, not a record.

Privacy: the browser encrypts the field values with AES-GCM before sending them. The
key is generated in the browser and kept in that browser's localStorage; the service
only ever holds ciphertext and never logs field values.

## API

Every response uses one envelope:

```json
{"success": true, "data": {}, "error": null}
```

| Method | Path | Body | Returns |
| --- | --- | --- | --- |
| POST | `/v1/sessions` | `{}` | `session_id` (32 hex), `ttl_seconds`, `expires_at` |
| PUT | `/v1/sessions/{id}/state` | `{"blob": "<base64>", "iv": "<base64>"}` | `saved_at`, `expires_at`, `bytes` |
| GET | `/v1/sessions/{id}/state` | — | `blob`, `iv`, `saved_at`, `expires_at` (404 when absent or expired) |
| DELETE | `/v1/sessions/{id}` | — | `{"deleted": true}` |
| GET | `/health` | — | liveness and configuration |

Errors: `UNAUTHORIZED` (401, no valid gateway secret), `NOT_FOUND` (404),
`BAD_BLOB` / `BAD_IV` (400), `BODY_TOO_LARGE` (413), `RATE_LIMITED` (429),
`METHOD_NOT_ALLOWED` (405).

Limits: 8192 bytes of ciphertext per session, 16 KB request body, 30 minute expiry
(extended by each read), 20,000 sessions in memory, 600 requests a minute per address
on `/v1`, 60 on `/demo/v1`.

## Namespaces

- `/v1/*` — the paid surface. When `RAPIDAPI_PROXY_SECRET` is set, every call must
  carry `X-RapidAPI-Proxy-Secret` with that value, so the only way in is through the
  RapidAPI gateway.
- `/demo/v1/*` — the same routes, open, 10 minute expiry, 60 requests a minute per
  address, used by the demo page on the same host.

## Snippet

```html
<script src="https://<host>/keep.js"
        data-endpoint="https://<host>"
        data-scope="v1"
        data-api-key="YOUR-RAPIDAPI-KEY"
        data-key="signup"></script>
```

Attributes: `data-endpoint` (`same` means this page's origin), `data-scope`
(`v1` or `demo/v1`), `data-api-key`, `data-key` (the name this form's saved state is
filed under), `data-form` (a selector; defaults to the first form on the page),
`data-keep-on-submit="true"`, `data-include-password="true"`, `data-debug="true"`.

JavaScript: `StayFilled.save()`, `StayFilled.flush()`, `StayFilled.restore()`,
`StayFilled.clear()`, `StayFilled.collect()`.

Mark a field to skip with `data-sf="skip"`; mark a code field with
`data-sf-code="1"` (or the standard `autocomplete="one-time-code"`) so it is saved
without waiting for the debounce.

## Run locally

```sh
node server.js            # http://localhost:8080/demo
node --test test/server.test.js
```

Environment: `PORT` (default 8080), `RAPIDAPI_PROXY_SECRET` (gates `/v1`),
`STATE_TTL_SECONDS` (default 1800).

## Deploy

The repo ships a `Dockerfile`; on Render create a free Web Service from this repo,
Docker runtime, and set `RAPIDAPI_PROXY_SECRET` as an environment variable.

## Tests

13 tests cover the envelope, the gateway gate, session creation, save/read round
trip, expiry handling for unknown ids, size limits, delete, the open demo namespace
and its isolation from `/v1`, CORS preflight, method checks and static files.
