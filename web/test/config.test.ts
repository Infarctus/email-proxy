import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  lockDurationSecs,
  maxLockHorizonSecs,
  permanentReadTtlSecs,
  permanentUnreadTtlSecs,
  readTtlSecs,
  tombstoneTtlSecs,
  ttlPairLabel,
  unreadTtlSecs,
} from '../src/config';
import type { Me } from '../src/types';

function me(overrides: Partial<Me> = {}): Me {
  return {
    id: 'u',
    name: 'n',
    domain: 'example.org',
    auth_mode: 'none',
    unread_ttl_hours: 24,
    read_ttl_hours: 4,
    permanent_unread_ttl_days: 7,
    permanent_read_ttl_hours: 24,
    permanent_slots_max: 5,
    lock_days: 7,
    max_lock_days: 30,
    email_forwarding_enabled: false,
    discord_forwarding_enabled: false,
    smtp_relay_configured: false,
    ...overrides,
  };
}

test('config falls back to the legacy hour/day fields', () => {
  const m = me();
  assert.equal(unreadTtlSecs(m), 24 * 3600);
  assert.equal(readTtlSecs(m), 4 * 3600);
  assert.equal(permanentUnreadTtlSecs(m), 7 * 86400);
  assert.equal(permanentReadTtlSecs(m), 24 * 3600);
  assert.equal(lockDurationSecs(m), 7 * 86400);
  assert.equal(maxLockHorizonSecs(m), 30 * 86400);
  assert.equal(tombstoneTtlSecs(m), 90 * 86400);
  assert.equal(ttlPairLabel(m, false), '24h / 4h');
  assert.equal(ttlPairLabel(m, true), '7d / 24h');
});

test('config prefers second-precision fields when present', () => {
  const m = me({
    unread_ttl_secs: 30 * 60,
    read_ttl_secs: 90,
    permanent_unread_ttl_secs: 36 * 3600,
    permanent_read_ttl_secs: 45 * 60,
    lock_duration_secs: 90 * 60,
    max_lock_horizon_secs: 47 * 3600,
    tombstone_ttl_secs: 30 * 86400,
  });
  assert.equal(unreadTtlSecs(m), 30 * 60);
  assert.equal(readTtlSecs(m), 90);
  assert.equal(permanentUnreadTtlSecs(m), 36 * 3600);
  assert.equal(permanentReadTtlSecs(m), 45 * 60);
  assert.equal(lockDurationSecs(m), 90 * 60);
  assert.equal(maxLockHorizonSecs(m), 47 * 3600);
  assert.equal(tombstoneTtlSecs(m), 30 * 86400);
  assert.equal(ttlPairLabel(m, false), '30m / 1m 30s');
  assert.equal(ttlPairLabel(m, true), '36h / 45m');
});

test('config ignores non-positive second-precision values except zero tombstone TTL', () => {
  const m = me({ unread_ttl_secs: 0, read_ttl_secs: -5, tombstone_ttl_secs: Number.NaN });
  assert.equal(unreadTtlSecs(m), 24 * 3600);
  assert.equal(readTtlSecs(m), 4 * 3600);
  assert.equal(tombstoneTtlSecs(m), 90 * 86400);
  assert.equal(tombstoneTtlSecs(me({ tombstone_ttl_secs: 0 })), 0);
  assert.equal(tombstoneTtlSecs(me({ tombstone_ttl_secs: -1 })), 90 * 86400);
});
