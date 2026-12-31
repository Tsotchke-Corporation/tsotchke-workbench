/* Q-Veil Drop Service Worker — Zero-RAM OPFS Streaming Attachment Downloads
 * Intercepts /qveil-sw-download/<token> and streams decrypted files directly from OPFS
 * with Content-Disposition: attachment so browsers save straight to Downloads without RAM spikes.
 */
(function (root) {
  'use strict';

  const SW_DOWNLOAD_PREFIX = '/qveil-sw-download/';
  const TOKEN_RE = /^[a-zA-Z0-9_-]{8,128}$/;
  const ALLOWED_OPFS_NAME_RE = /^(?:qveil-[a-zA-Z0-9_-]{1,96}\.bin|qveil-drop-[a-zA-Z0-9_-]{1,96}\.part)$/;
  const DEFAULT_ENTRY_TTL_MS = 60 * 60 * 1000; // 1 hour

  function isValidDownloadToken(token) {
    return typeof token === 'string' && TOKEN_RE.test(token);
  }

  function isAllowedOpfsFileName(fileName) {
    return typeof fileName === 'string' && ALLOWED_OPFS_NAME_RE.test(fileName);
  }

  function sanitizeDownloadFilename(raw) {
    const str = String(raw || '').replace(/\\/g, '/');
    const base = str.split('/').pop() || '';
    const cleaned = base
      .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069"<>|:*?]/g, '_')
      .replace(/^\.+/, '')
      .trim();
    if (!cleaned || cleaned === '.' || cleaned === '..') {
      return 'qveil-decrypted-file.bin';
    }
    return cleaned.slice(0, 200);
  }

  function buildContentDisposition(rawFilename) {
    const safe = sanitizeDownloadFilename(rawFilename);
    const asciiFallback = safe.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_');
    const utf8Encoded = encodeURIComponent(safe).replace(
      /[!'()*]/g,
      (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase()
    );
    return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
  }

  function sanitizeMimeType(_rawMime) {
    // Always force binary octet-stream for downloaded user attachments to prevent active content execution
    return 'application/octet-stream';
  }

  function createSwDownloadRegistry({ ttlMs = DEFAULT_ENTRY_TTL_MS, nowFn = Date.now } = {}) {
    const entries = new Map();

    function prune() {
      const now = nowFn();
      for (const [token, entry] of entries.entries()) {
        if (now - entry.createdAt >= ttlMs) {
          entries.delete(token);
        }
      }
    }

    function register({ token, opfsFileName, filename, mime, size }) {
      prune();
      if (!isValidDownloadToken(token)) {
        return { ok: false, error: 'Invalid download token' };
      }
      if (!isAllowedOpfsFileName(opfsFileName)) {
        return { ok: false, error: 'Disallowed OPFS file name' };
      }
      const entry = {
        token,
        opfsFileName,
        filename: sanitizeDownloadFilename(filename),
        mime: sanitizeMimeType(mime),
        size: Number.isSafeInteger(size) && size >= 0 ? size : null,
        createdAt: nowFn(),
      };
      entries.set(token, entry);
      return {
        ok: true,
        downloadUrl: SW_DOWNLOAD_PREFIX + encodeURIComponent(token),
        entry,
      };
    }

    function unregister(token) {
      if (typeof token !== 'string') return false;
      return entries.delete(token);
    }

    function get(token) {
      prune();
      if (!isValidDownloadToken(token)) return null;
      return entries.get(token) || null;
    }

    return {
      register,
      unregister,
      get,
      prune,
      size: () => entries.size,
    };
  }

  async function buildOpfsStreamResponse(entry, navOverride = null) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (!nav || !nav.storage || typeof nav.storage.getDirectory !== 'function') {
      return new Response('OPFS storage unavailable', { status: 503 });
    }
    try {
      const opfsRoot = await nav.storage.getDirectory();
      const handle = await opfsRoot.getFileHandle(entry.opfsFileName, { create: false });
      const file = await handle.getFile();
      const body = typeof file.stream === 'function' ? file.stream() : file;
      const headers = {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': buildContentDisposition(entry.filename),
        'Content-Security-Policy': "default-src 'none'; sandbox",
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      };
      if (typeof file.size === 'number' && Number.isFinite(file.size) && file.size >= 0) {
        headers['Content-Length'] = String(file.size);
      }
      return new Response(body, { status: 200, headers });
    } catch (_err) {
      return new Response('Decrypted file no longer in local OPFS vault', { status: 404 });
    }
  }

  if (typeof module === 'object' && module.exports) {
    module.exports = {
      SW_DOWNLOAD_PREFIX,
      isValidDownloadToken,
      isAllowedOpfsFileName,
      sanitizeDownloadFilename,
      buildContentDisposition,
      sanitizeMimeType,
      createSwDownloadRegistry,
      buildOpfsStreamResponse,
    };
  }

  if (typeof self !== 'undefined' && typeof self.addEventListener === 'function' && typeof self.clients !== 'undefined') {
    const registry = createSwDownloadRegistry();

    self.addEventListener('install', (event) => {
      if (typeof self.skipWaiting === 'function') {
        event.waitUntil(self.skipWaiting());
      }
    });

    self.addEventListener('activate', (event) => {
      if (self.clients && typeof self.clients.claim === 'function') {
        event.waitUntil(self.clients.claim());
      }
    });

    self.addEventListener('message', (event) => {
      const data = event && event.data ? event.data : {};
      const replyPort = event && event.ports && event.ports[0] ? event.ports[0] : null;
      const reply = (payload) => {
        if (replyPort && typeof replyPort.postMessage === 'function') {
          replyPort.postMessage(payload);
        }
      };

      if (data.type === 'register_download') {
        const res = registry.register({
          token: data.token,
          opfsFileName: data.opfsFileName,
          filename: data.filename,
          mime: data.mime,
          size: data.size,
        });
        reply(res);
      } else if (data.type === 'unregister_download') {
        reply({ ok: true, removed: registry.unregister(data.token) });
      } else if (data.type === 'ping') {
        reply({ ok: true, ready: true });
      }
    });

    self.addEventListener('fetch', (event) => {
      const req = event.request;
      if (!req || req.method !== 'GET') return;
      let urlObj;
      try {
        urlObj = new URL(req.url);
      } catch (_e) {
        return;
      }
      if (urlObj.origin !== self.location.origin) return;
      if (!urlObj.pathname.startsWith(SW_DOWNLOAD_PREFIX)) return;

      const rawToken = urlObj.pathname.slice(SW_DOWNLOAD_PREFIX.length);
      let token = '';
      try {
        token = decodeURIComponent(rawToken);
      } catch (_e) {
        token = '';
      }
      const entry = registry.get(token);
      if (!entry) {
        event.respondWith(new Response('Download link expired or unknown', { status: 404 }));
        return;
      }
      event.respondWith(buildOpfsStreamResponse(entry));
    });
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
