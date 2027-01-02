'use strict';

/**
 * Standalone HTTP Route Handler for Wave 134:
 * /llms.txt, /llms-full.txt, /sitemap.xml, /robots.txt, /feed.xml,
 * /compare/:slug, /support (+ /api/support/*), /partners (+ /api/partners/*).
 */

const fs = require('node:fs');
const path = require('node:path');
const {
  renderLlmsTxt,
  renderLlmsFullTxt,
  renderSitemapXml,
  renderRobotsTxt,
  renderAtomFeedXml,
  renderComparisonPage,
} = require('./growth_and_seo');

const DEFAULT_PUBLIC_DIR = path.join(__dirname, '..', 'public');
const DEFAULT_PUBLIC_ORIGIN = 'https://workbench.tsotchke.net';
const STRICT_HTML_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data:; connect-src 'self'; object-src 'none'; " +
  "base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

const STATIC_ROUTES = Object.freeze({
  '/support': { file: 'support.html', mime: 'text/html; charset=utf-8', html: true },
  '/support.js': { file: 'support.js', mime: 'application/javascript; charset=utf-8', html: false },
  '/partners': { file: 'partners.html', mime: 'text/html; charset=utf-8', html: true },
  '/partners.js': { file: 'partners.js', mime: 'application/javascript; charset=utf-8', html: false },
});

function defaultReadJsonBody(req, maxBytes = 16 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        const err = new Error('Payload too large');
        err.statusCode = 413;
        return reject(err);
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) return;
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch {
        const err = new Error('Invalid JSON body');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', (err) => { if (!tooLarge) reject(err); });
  });
}

function defaultSendJson(res, status, data, extraHeaders) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
    ...(extraHeaders || {}),
  });
  res.end(JSON.stringify(data));
}

function sendText(res, method, status, contentType, body, extraHeaders) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': String(buf.length),
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    ...(extraHeaders || {}),
  });
  if (method === 'HEAD') return res.end();
  res.end(buf);
}

function loadStaticAsset(assetKey, fileName, staticFiles, publicDir) {
  if (staticFiles && typeof staticFiles === 'object') {
    if (typeof staticFiles[assetKey] === 'string' || Buffer.isBuffer(staticFiles[assetKey])) return staticFiles[assetKey];
    if (typeof staticFiles[fileName] === 'string' || Buffer.isBuffer(staticFiles[fileName])) return staticFiles[fileName];
  }
  try { return fs.readFileSync(path.join(publicDir || DEFAULT_PUBLIC_DIR, fileName)); } catch { return null; }
}

async function parseJsonOrReplyError(req, res, readJsonBody, sendJson, maxBytes = 16 * 1024) {
  try {
    const body = await readJsonBody(req, maxBytes);
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      sendJson(res, 400, { ok: false, error: 'JSON object body required' });
      return null;
    }
    return body;
  } catch (err) {
    sendJson(res, Number.isInteger(err && err.statusCode) ? err.statusCode : 400, { ok: false, error: (err && err.message) || 'Invalid request body' });
    return null;
  }
}

async function handleWave134Http(req, res, ctx = {}) {
  const publicOrigin = ctx.publicOrigin || DEFAULT_PUBLIC_ORIGIN;
  const parsedUrl = ctx.url instanceof URL ? ctx.url : new URL(req.url || '/', publicOrigin);
  const pathname = typeof ctx.pathname === 'string' ? ctx.pathname : parsedUrl.pathname;
  const clientIp = ctx.clientIp || (req.socket && req.socket.remoteAddress) || '127.0.0.1';
  const readJsonBody = typeof ctx.readJsonBody === 'function' ? ctx.readJsonBody : defaultReadJsonBody;
  const sendJson = typeof ctx.sendJson === 'function' ? ctx.sendJson : defaultSendJson;
  const method = (req.method || 'GET').toUpperCase();
  const isRead = method === 'GET' || method === 'HEAD';

  if (isRead) {
    const textRoutes = {
      '/llms.txt': ['text/plain; charset=utf-8', renderLlmsTxt],
      '/llms-full.txt': ['text/plain; charset=utf-8', renderLlmsFullTxt],
      '/sitemap.xml': ['application/xml; charset=utf-8', renderSitemapXml],
      '/robots.txt': ['text/plain; charset=utf-8', renderRobotsTxt],
      '/feed.xml': ['application/atom+xml; charset=utf-8', renderAtomFeedXml],
    };
    if (Object.hasOwn(textRoutes, pathname)) {
      const [mime, renderFn] = textRoutes[pathname];
      sendText(res, method, 200, mime, renderFn(publicOrigin), { 'Cache-Control': 'public, max-age=300' });
      return true;
    }
    if (pathname.startsWith('/compare/')) {
      const html = renderComparisonPage(pathname.slice('/compare/'.length).replace(/\/+$/, ''), publicOrigin);
      if (!html) { sendJson(res, 404, { ok: false, error: 'Unknown comparison page' }); return true; }
      sendText(res, method, 200, 'text/html; charset=utf-8', html, { 'Cache-Control': 'public, max-age=300', 'Content-Security-Policy': STRICT_HTML_CSP });
      return true;
    }
    if (Object.hasOwn(STATIC_ROUTES, pathname)) {
      const spec = STATIC_ROUTES[pathname];
      const content = loadStaticAsset(pathname, spec.file, ctx.staticFiles, ctx.publicDir);
      if (!content) { sendJson(res, 404, { ok: false, error: `Asset ${spec.file} not found` }); return true; }
      const extra = spec.html ? { 'Cache-Control': 'no-cache', 'Content-Security-Policy': STRICT_HTML_CSP } : { 'Cache-Control': 'no-cache' };
      sendText(res, method, 200, spec.mime, content, extra);
      return true;
    }
  }

  if (pathname === '/api/support/ask' && method === 'POST') {
    if (!ctx.concierge) { sendJson(res, 503, { ok: false, error: 'Support concierge unavailable' }); return true; }
    const body = await parseJsonOrReplyError(req, res, readJsonBody, sendJson);
    if (!body) return true;
    const out = await ctx.concierge.ask({ question: body.question, message: body.message, includeLiveStatus: Boolean(body.includeLiveStatus), ip: clientIp });
    sendJson(res, out.statusCode || (out.ok ? 200 : 400), out);
    return true;
  }

  if (pathname === '/api/support/ticket' && method === 'POST') {
    if (!ctx.concierge) { sendJson(res, 503, { ok: false, error: 'Support concierge unavailable' }); return true; }
    const body = await parseJsonOrReplyError(req, res, readJsonBody, sendJson);
    if (!body) return true;
    const out = await ctx.concierge.submitTicket({ category: body.category, message: body.message, stripeSessionId: body.stripeSessionId, contactRef: body.contactRef, ip: clientIp });
    sendJson(res, out.statusCode || (out.ok ? 201 : 400), out, out.statusCode === 429 && out.retryAfterSec ? { 'Retry-After': String(out.retryAfterSec) } : undefined);
    return true;
  }

  if (pathname === '/api/support/tickets' && method === 'GET') {
    if (!ctx.concierge) { sendJson(res, 503, { ok: false, error: 'Support concierge unavailable' }); return true; }
    const out = ctx.concierge.listTickets({
      adminHeader: req.headers && req.headers['x-qveil-wall-admin'],
      adminKeyOverride: ctx.adminKey,
      category: parsedUrl.searchParams.get('category') || '',
      limit: parsedUrl.searchParams.get('limit') || 50,
    });
    sendJson(res, out.statusCode || (out.ok ? 200 : 403), out);
    return true;
  }

  if (pathname === '/api/partners/register' && method === 'POST') {
    if (!ctx.partnerStore) { sendJson(res, 503, { ok: false, error: 'Partner store unavailable' }); return true; }
    const body = await parseJsonOrReplyError(req, res, readJsonBody, sendJson);
    if (!body) return true;
    const out = ctx.partnerStore.registerPartner({ handle: body.handle, payoutMethod: body.payoutMethod, payoutDest: body.payoutDest, channelUrl: body.channelUrl, ip: clientIp });
    sendJson(res, out.statusCode || (out.ok ? 201 : 400), out, out.statusCode === 429 && out.retryAfterSec ? { 'Retry-After': String(out.retryAfterSec) } : undefined);
    return true;
  }

  if (pathname === '/api/partners/stats' && method === 'GET') {
    if (!ctx.partnerStore) { sendJson(res, 503, { ok: false, error: 'Partner store unavailable' }); return true; }
    const handle = parsedUrl.searchParams.get('handle') || (req.headers && req.headers['x-qveil-partner-handle']) || '';
    const token = (req.headers && req.headers['x-qveil-partner-token']) || '';
    const out = ctx.partnerStore.getPartnerStats(handle, token);
    sendJson(res, out.statusCode || (out.ok ? 200 : 403), out);
    return true;
  }

  return false;
}

module.exports = { STRICT_HTML_CSP, handleWave134Http };
