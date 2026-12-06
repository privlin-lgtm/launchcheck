import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { headerFindings } from '../src/checks/headers.js';

// LaunchCheck must pass its own headers check (docs/PLAN.md). The live front end's headers
// come from client/vercel.json, which is plain JSON and cannot hold comments, so the reason
// for each header is written here, and this test fails if a change to that file would make
// our own site fail check 2 or break the app.
//
// Why each header:
// - Content-Security-Policy: everything 'self'. The Vite build emits only external
//   /assets/*.js and *.css files (no inline scripts or styles), fonts are system fonts,
//   and API calls go to /api on the same origin (the Vercel rewrite below), so connect-src
//   'self' covers them. img-src also allows data: because Vite inlines small images as
//   data URLs. frame-ancestors 'none' stops other sites framing the app.
// - X-Content-Type-Options nosniff: browsers must not guess file types.
// - X-Frame-Options DENY: the same framing rule for browsers that ignore frame-ancestors.
// - Referrer-Policy strict-origin-when-cross-origin: other sites see only our origin.
// - Permissions-Policy: the app needs no camera, microphone, location, payment or USB.
//   It must not list publickey-credentials-create or -get: their default is 'self', which
//   passkeys need, and an empty list "=()" would switch passkey sign-in off.
// Strict-Transport-Security is not set here: Vercel already sends a two-year HSTS header.
const vercel = JSON.parse(readFileSync(new URL('../../client/vercel.json', import.meta.url), 'utf8'));

// The headers Vercel adds to every page, with lowercase names, as fetchHeaders returns them.
function siteHeaders() {
  const rule = vercel.headers.find((h) => h.source === '/(.*)');
  assert.ok(rule, 'client/vercel.json has a header rule for every path');
  const headers = Object.fromEntries(rule.headers.map((h) => [h.key.toLowerCase(), h.value]));
  // Vercel's default HSTS header (seen live on 2026-12-01).
  headers['strict-transport-security'] ??= 'max-age=63072000; includeSubDomains; preload';
  return headers;
}

// The CSP as { directive: [sources] }.
function cspDirectives() {
  return Object.fromEntries(
    siteHeaders()['content-security-policy']
      .split(';')
      .map((d) => d.trim().split(/\s+/))
      .filter(([name]) => name)
      .map(([name, ...sources]) => [name, sources]),
  );
}

test('the front end passes our own headers check', () => {
  assert.deepEqual(headerFindings(siteHeaders()), []);
});

test('the CSP allows only what the app loads, and no inline scripts', () => {
  const csp = cspDirectives();
  assert.deepEqual(csp['script-src'], ["'self'"]);
  // API calls are same-origin through the rewrite; a CSP without 'self' here breaks log-in and scans.
  assert.ok(csp['connect-src'].includes("'self'"));
  assert.deepEqual(csp['frame-ancestors'], ["'none'"]);
  assert.deepEqual(csp['object-src'], ["'none'"]);
  for (const [name, sources] of Object.entries(csp)) {
    assert.ok(!sources.includes("'unsafe-inline'") && !sources.includes("'unsafe-eval'"), `${name} has no unsafe source`);
  }
});

test('Permissions-Policy leaves passkeys on', () => {
  const policy = siteHeaders()['permissions-policy'];
  assert.doesNotMatch(policy, /publickey-credentials-(create|get)\s*=\s*\(\s*\)/);
});

test('the /api rewrite to the Render API is still there', () => {
  assert.deepEqual(vercel.rewrites, [
    { source: '/api/:path*', destination: 'https://launchcheck-api-rtk0.onrender.com/api/:path*' },
  ]);
});
