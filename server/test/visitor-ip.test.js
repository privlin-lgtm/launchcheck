import { mock, test } from 'node:test';
import assert from 'node:assert/strict';
import { visitorIp } from '../src/routes/auth.js';

// Its own file, so it runs in a fresh process: the "warn once" flag in visitorIp starts unset.

const ip = (forwarded, extra = {}) =>
  visitorIp({ headers: { ...(forwarded ? { forwarded } : {}), ...extra }, ip: '192.0.2.1' });

test('visitorIp reads the Forwarded header Vercel sets, and falls back to req.ip', () => {
  assert.equal(ip('for=198.51.100.7;host=api.example;proto=https'), '198.51.100.7');
  assert.equal(ip('For="198.51.100.7:5678"'), '198.51.100.7');
  assert.equal(ip('for="[2001:db8::1]:443";proto=https'), '2001:db8::1');
  assert.equal(ip('for=198.51.100.7 ;proto=https'), '198.51.100.7');
  // Several elements: the last one is the nearest proxy's (Vercel's) view.
  assert.equal(ip('for=203.0.113.1, for=198.51.100.7'), '198.51.100.7');
  // Missing, junk or hidden-name values: fall back to req.ip.
  assert.equal(ip(undefined), '192.0.2.1');
  assert.equal(ip('for=unknown'), '192.0.2.1');
  assert.equal(ip('for=_hidden;proto=https'), '192.0.2.1');
  assert.equal(ip('proto=https'), '192.0.2.1');
});

test('falling back behind a proxy logs at most one warning an hour, not one per request', () => {
  const warn = mock.method(console, 'warn', () => {});
  mock.timers.enable({ apis: ['Date'], now: Date.now() });
  try {
    // No X-Forwarded-For (local dev, the tests above): no warning.
    ip(undefined);
    assert.equal(warn.mock.callCount(), 0);
    // Behind a proxy with an unusable Forwarded: warn once, then stay quiet within the hour.
    assert.equal(ip('for=unknown', { 'x-forwarded-for': '203.0.113.5' }), '192.0.2.1');
    ip(undefined, { 'x-forwarded-for': '203.0.113.5' });
    assert.equal(warn.mock.callCount(), 1);
    // An hour later it warns again.
    mock.timers.tick(60 * 60 * 1000);
    ip(undefined, { 'x-forwarded-for': '203.0.113.5' });
    assert.equal(warn.mock.callCount(), 2);
  } finally {
    mock.timers.reset();
    warn.mock.restore();
  }
});
