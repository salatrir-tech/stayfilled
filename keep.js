/* StayFilled client: keeps a visitor's place in a form, including the code field.
 *
 * Usage on your page:
 *   <script src="https://<your-host>/keep.js"
 *           data-endpoint="https://<your-host>" data-scope="v1" data-key="signup-code"
 *           data-api-key="<your RapidAPI key>"></script>
 *
 * Everything below is optional; the snippet also works with no server at all and
 * then saves only in the browser.
 *
 * Values are encrypted in the browser with AES-GCM before they are sent. The key is
 * generated here and kept in this browser's localStorage; the service only ever
 * receives ciphertext.
 */
(function () {
  'use strict';

  var script = document.currentScript;
  var cfg = window.StayFilledConfig || {};
  function attr(name) {
    return script && script.getAttribute ? script.getAttribute('data-' + name) : null;
  }

  var RAW_ENDPOINT = cfg.endpoint || attr('endpoint') || '';
  var ENDPOINT = RAW_ENDPOINT === 'same' ? location.origin : RAW_ENDPOINT.replace(/\/+$/, '');
  var SCOPE = cfg.scope || attr('scope') || 'v1';
  var API_KEY = cfg.apiKey || attr('api-key') || '';
  var KEY_NAME = cfg.key || attr('key') || 'sf:' + location.pathname;
  var FORM_SELECTOR = cfg.form || attr('form') || null;
  var KEEP_ON_SUBMIT = cfg.keepOnSubmit === true || attr('keep-on-submit') === 'true';
  var INCLUDE_PASSWORD = cfg.includePassword === true;
  var DEBOUNCE_MS = Number(cfg.debounceMs || 300);
  var DEBUG = cfg.debug === true || attr('debug') === 'true';

  var LS_STATE = 'sf.state:' + KEY_NAME;
  var LS_CRYPTO = 'sf.key:' + KEY_NAME;
  var LS_SESSION = 'sf.session:' + KEY_NAME;
  var SKIP_TYPES = { password: !INCLUDE_PASSWORD, hidden: true, file: true, submit: true, button: true, reset: true, image: true };

  function log() {
    if (!DEBUG || !window.console) return;
    var args = ['[StayFilled]'].concat([].slice.call(arguments));
    console.log.apply(console, args);
  }

  function b64(bytes) {
    var s = '';
    var u = new Uint8Array(bytes);
    for (var i = 0; i < u.length; i += 1) s += String.fromCharCode(u[i]);
    return btoa(s);
  }
  function unb64(text) {
    var bin = atob(text);
    var u = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
    return u;
  }

  function cryptoAvailable() {
    return Boolean(window.crypto && window.crypto.subtle && window.crypto.getRandomValues);
  }

  function getCryptoKey() {
    if (!cryptoAvailable()) return Promise.resolve(null);
    var raw = null;
    try { raw = localStorage.getItem(LS_CRYPTO); } catch (e) { return Promise.resolve(null); }
    if (!raw) {
      raw = b64(crypto.getRandomValues(new Uint8Array(32)));
      try { localStorage.setItem(LS_CRYPTO, raw); } catch (e) { return Promise.resolve(null); }
    }
    return crypto.subtle.importKey('raw', unb64(raw), 'AES-GCM', false, ['encrypt', 'decrypt']);
  }

  function encrypt(text) {
    return getCryptoKey().then(function (key) {
      if (!key) return null;
      var iv = crypto.getRandomValues(new Uint8Array(12));
      return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, new TextEncoder().encode(text)).then(function (buf) {
        return { blob: b64(buf), iv: b64(iv) };
      });
    });
  }

  function decrypt(blob, iv) {
    return getCryptoKey().then(function (key) {
      if (!key) return null;
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) }, key, unb64(blob)).then(function (buf) {
        return new TextDecoder().decode(buf);
      });
    });
  }

  function fields() {
    var root = FORM_SELECTOR ? document.querySelector(FORM_SELECTOR) : document;
    if (!root) return [];
    var list = root.querySelectorAll('input, textarea, select');
    var out = [];
    for (var i = 0; i < list.length; i += 1) {
      var el = list[i];
      if (!el.name || el.disabled) continue;
      if (el.getAttribute('data-sf') === 'skip') continue;
      var type = (el.getAttribute('type') || '').toLowerCase();
      if (type && SKIP_TYPES[type]) continue;
      if (el.type === 'checkbox' || el.type === 'radio') {
        out.push(el);
        continue;
      }
      out.push(el);
    }
    return out;
  }

  function collect() {
    var data = {};
    fields().forEach(function (el) {
      if (el.type === 'checkbox' || el.type === 'radio') {
        if (el.checked) data[el.name] = el.value;
        return;
      }
      if (el.value) data[el.name] = el.value;
    });
    return data;
  }

  function apply(data) {
    if (!data) return 0;
    var filled = 0;
    fields().forEach(function (el) {
      if (!(el.name in data)) return;
      var saved = data[el.name];
      if (el.type === 'checkbox' || el.type === 'radio') {
        if (saved === el.value && !el.checked) {
          el.checked = true;
          filled += 1;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
        }
        return;
      }
      if (el.value) return; // never overwrite what the visitor or the page already put there
      el.value = saved;
      filled += 1;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
    });
    return filled;
  }

  function saveLocal(data) {
    try {
      localStorage.setItem(LS_STATE, JSON.stringify({ v: 1, t: Date.now(), fields: data }));
      return true;
    } catch (e) {
      return false;
    }
  }

  function readLocal() {
    try {
      var raw = localStorage.getItem(LS_STATE);
      if (!raw) return null;
      var parsed = JSON.parse(raw);
      return parsed && parsed.fields ? parsed.fields : null;
    } catch (e) {
      return null;
    }
  }

  function clearLocal() {
    try { localStorage.removeItem(LS_STATE); } catch (e) { /* ignore */ }
  }

  function api(path, options) {
    var headers = { 'content-type': 'application/json' };
    if (API_KEY) headers['X-RapidAPI-Key'] = API_KEY;
    return fetch(ENDPOINT + '/' + SCOPE + path, Object.assign({ headers: headers }, options)).then(function (r) {
      if (!r.ok) throw new Error('StayFilled HTTP ' + r.status);
      return r.json();
    });
  }

  function session() {
    var id = null;
    try { id = localStorage.getItem(LS_SESSION); } catch (e) { id = null; }
    if (id) return Promise.resolve(id);
    return api('/sessions', { method: 'POST', body: '{}' }).then(function (body) {
      var created = body && body.data && body.data.session_id;
      if (!created) throw new Error('no session id');
      try { localStorage.setItem(LS_SESSION, created); } catch (e) { /* ignore */ }
      return created;
    });
  }

  var lastSent = '';

  function saveServer(data, useBeaconLike) {
    if (!ENDPOINT || !cryptoAvailable()) return Promise.resolve(false);
    var json = JSON.stringify(data);
    if (json === lastSent) return Promise.resolve(true);
    return encrypt(json).then(function (enc) {
      if (!enc) return false;
      return session().then(function (id) {
        return api('/sessions/' + id + '/state', {
          method: 'PUT',
          body: JSON.stringify(enc),
          keepalive: useBeaconLike === true,
        });
      }).then(function () {
        lastSent = json;
        return true;
      });
    }).catch(function (err) {
      log('server save failed', err && err.message);
      return false;
    });
  }

  function restoreFromServer() {
    if (!ENDPOINT || !cryptoAvailable()) return Promise.resolve(0);
    var id = null;
    try { id = localStorage.getItem(LS_SESSION); } catch (e) { id = null; }
    if (!id) return Promise.resolve(0);
    return api('/sessions/' + id + '/state', { method: 'GET' }).then(function (body) {
      var d = body && body.data;
      if (!d || !d.blob) return 0;
      return decrypt(d.blob, d.iv).then(function (text) {
        if (!text) return 0;
        var data = JSON.parse(text);
        saveLocal(data);
        return apply(data);
      });
    }).catch(function (err) {
      log('server restore failed', err && err.message);
      return 0;
    });
  }

  var timer = null;
  function scheduleSave(immediate) {
    if (timer) clearTimeout(timer);
    var run = function () {
      var data = collect();
      saveLocal(data);
      saveServer(data, false);
    };
    if (immediate) run();
    else timer = setTimeout(run, DEBOUNCE_MS);
  }

  function flush() {
    var data = collect();
    saveLocal(data);
    return saveServer(data, true);
  }

  function clear() {
    clearLocal();
    lastSent = '';
    if (!ENDPOINT) return Promise.resolve(true);
    var id = null;
    try { id = localStorage.getItem(LS_SESSION); } catch (e) { id = null; }
    if (!id) return Promise.resolve(true);
    return api('/sessions/' + id, { method: 'DELETE' }).then(function () {
      try { localStorage.removeItem(LS_SESSION); } catch (e) { /* ignore */ }
      return true;
    }).catch(function () { return false; });
  }

  function bind() {
    fields().forEach(function (el) {
      if (el.getAttribute('data-sf-bound') === '1') return;
      el.setAttribute('data-sf-bound', '1');
      var isCode = (el.getAttribute('autocomplete') || '') === 'one-time-code' || el.getAttribute('data-sf-code') === '1';
      el.addEventListener('input', function () {
        // A code field is the one the visitor leaves to read a message: save it at once.
        scheduleSave(isCode && el.value.length >= 4);
      });
      el.addEventListener('change', function () { scheduleSave(false); });
    });
    var form = FORM_SELECTOR ? document.querySelector(FORM_SELECTOR) : document.querySelector('form');
    if (form && !KEEP_ON_SUBMIT) {
      form.addEventListener('submit', function () {
        // Give the page a tick to send the form, then drop the copy.
        setTimeout(clear, 4000);
      });
    }
    window.addEventListener('pagehide', flush);
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'hidden') flush();
    });
  }

  function start() {
    bind();
    var local = readLocal();
    if (local) {
      var n = apply(local);
      log('restored', n, 'fields from this browser');
    }
    if (ENDPOINT && cryptoAvailable()) {
      restoreFromServer().then(function (n) {
        if (n) log('restored', n, 'fields from the server copy');
      });
    }
  }

  window.StayFilled = {
    save: function () { scheduleSave(true); },
    flush: flush,
    restore: function () {
      var local = readLocal();
      var n = local ? apply(local) : 0;
      return restoreFromServer().then(function (m) { return n + m; });
    },
    clear: clear,
    collect: collect,
    endpoint: ENDPOINT,
    scope: SCOPE,
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
