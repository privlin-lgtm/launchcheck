import { test } from 'node:test';
import assert from 'node:assert/strict';
import { headerFindings } from '../src/checks/headers.js';
import { scanScore, SEVERITY_POINTS } from '../src/score.js';

// The scan score (card 6): pure function, no database or network needed.
// The route itself is covered by headers.test.js, which asserts no score on failed scans.
const ALL_DONE = { headers: 'done', secrets: 'done', supabase: 'done' };
const finding = (severity) => ({ check_type: 'secrets', severity, title: 'x', details: {} });

test('a clean scan with every check done scores 100', () => {
  assert.equal(scanScore([], ALL_DONE), 100);
});

test('each finding takes its points off: one critical gives 60', () => {
  assert.equal(scanScore([finding('critical')], ALL_DONE), 60);
  assert.equal(scanScore([finding('high'), finding('medium'), finding('low')], ALL_DONE), 100 - 20 - 8 - 3);
  assert.deepEqual(SEVERITY_POINTS, { critical: 40, high: 20, medium: 8, low: 3 });
});

test('a page with no security headers at all scores 50', () => {
  assert.equal(scanScore(headerFindings({}), ALL_DONE), 50);
});

test('the score never goes below 0', () => {
  assert.equal(scanScore(Array.from({ length: 5 }, () => finding('critical')), ALL_DONE), 0);
});

test('a skipped Supabase check (no project added) still gets a score', () => {
  assert.equal(scanScore([finding('low')], { headers: 'done', secrets: 'done', supabase: 'skipped' }), 97);
});

test('a failed or not-run check means no score, even with no findings', () => {
  assert.equal(scanScore([], { headers: 'failed', secrets: 'done', supabase: 'skipped' }), null);
  assert.equal(scanScore([], { headers: 'done', secrets: 'not_run', supabase: 'skipped' }), null);
  assert.equal(scanScore([finding('critical')], { headers: 'done', secrets: 'done', supabase: 'failed' }), null);
});
