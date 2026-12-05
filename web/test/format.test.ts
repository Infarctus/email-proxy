import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fmtAgo, fmtDuration, fmtDurationLong, fmtRemaining, fmtSize } from '../src/format';

test('fmtDuration picks the largest non-zero units', () => {
  assert.equal(fmtDuration(90 * 86400), '90d');
  assert.equal(fmtDuration(7 * 86400), '7d');
  assert.equal(fmtDuration(24 * 3600), '24h');
  assert.equal(fmtDuration(30 * 60), '30m');
  assert.equal(fmtDuration(45), '45s');
  assert.equal(fmtDuration(90 * 60), '1h 30m');
  assert.equal(fmtDuration(36 * 3600), '36h');
  assert.equal(fmtDuration(48 * 3600), '2d');
});

test('fmtDuration never shows a leading 0 unit for custom TTLs', () => {
  for (const secs of [1, 59, 60, 61, 3599, 3600, 86399, 86400]) {
    const out = fmtDuration(secs);
    assert.ok(!out.startsWith('0'), `${secs}s rendered as ${out}`);
    assert.ok(!out.includes('0d') && !out.includes('0h'), `${secs}s rendered as ${out}`);
  }
  assert.equal(fmtDuration(0), '0s');
  assert.equal(fmtDuration(-5), '0s');
  assert.equal(fmtDuration(Number.NaN), '0s');
  assert.equal(fmtDuration(Number.POSITIVE_INFINITY), '0s');
});

test('fmtDurationLong spells out days/hours/minutes', () => {
  assert.equal(fmtDurationLong(90 * 86400), '90 days');
  assert.equal(fmtDurationLong(86400), '24 hours');
  assert.equal(fmtDurationLong(24 * 3600), '24 hours');
  assert.equal(fmtDurationLong(48 * 3600), '2 days');
  assert.equal(fmtDurationLong(90 * 60), '1 hour 30 minutes');
  assert.equal(fmtDurationLong(0), '0 seconds');
});

test('fmtSize formats bytes, KiB and MiB', () => {
  assert.equal(fmtSize(0), '0 B');
  assert.equal(fmtSize(1023), '1023 B');
  assert.equal(fmtSize(1024), '1.0 KB');
  assert.equal(fmtSize(1536), '1.5 KB');
  assert.equal(fmtSize(1024 * 1024), '1.00 MB');
});

test('fmtRemaining / fmtAgo are relative to the current clock', () => {
  const realNow = Date.now;
  const nowMs = 1_700_000_000_000;
  Date.now = () => nowMs;
  try {
    const now = nowMs / 1000;
    assert.equal(fmtRemaining(now + 90 * 86400), '90d 0h');
    assert.equal(fmtRemaining(now + 24 * 3600), '1d 0h');
    assert.equal(fmtRemaining(now + 90 * 60), '1h 30m');
    assert.equal(fmtRemaining(now + 30), '1m');
    assert.equal(fmtRemaining(now - 1), 'expired');
    assert.equal(fmtRemaining(null), '—');
    assert.equal(fmtAgo(now - 30), 'just now');
    assert.equal(fmtAgo(now - 120), '2m ago');
    assert.equal(fmtAgo(now - 3 * 3600), '3h ago');
  } finally {
    Date.now = realNow;
  }
});
