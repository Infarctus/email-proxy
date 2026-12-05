// Resolves the second-precision dynamic-config fields with fallbacks to the
// legacy hour/day fields, so the UI works both before and after backend updates.
// Leaf-adjacent: only imports the pure formatters and a type.

import { fmtDuration, fmtDurationLong, fmtTtlPair } from './format';
import type { Me } from './types';

const HOUR = 3600;
const DAY = 86400;

export const DEFAULT_TOMBSTONE_TTL_SECS = 90 * DAY;

function pick(secs: number | undefined, fallback: number): number {
  return typeof secs === 'number' && Number.isFinite(secs) && secs > 0 ? secs : fallback;
}

export function unreadTtlSecs(me: Me): number {
  return pick(me.unread_ttl_secs, me.unread_ttl_hours * HOUR);
}

export function readTtlSecs(me: Me): number {
  return pick(me.read_ttl_secs, me.read_ttl_hours * HOUR);
}

export function permanentUnreadTtlSecs(me: Me): number {
  return pick(me.permanent_unread_ttl_secs, me.permanent_unread_ttl_days * DAY);
}

export function permanentReadTtlSecs(me: Me): number {
  return pick(me.permanent_read_ttl_secs, me.permanent_read_ttl_hours * HOUR);
}

export function lockDurationSecs(me: Me): number {
  return pick(me.lock_duration_secs, me.lock_days * DAY);
}

export function maxLockHorizonSecs(me: Me): number {
  return pick(me.max_lock_horizon_secs, me.max_lock_days * DAY);
}

export function tombstoneTtlSecs(me: Me): number {
  const secs = me.tombstone_ttl_secs;
  return typeof secs === 'number' && Number.isFinite(secs) && secs >= 0
    ? secs
    : DEFAULT_TOMBSTONE_TTL_SECS;
}

/** `unread / read` label for a permanent or temporary address. */
export function ttlPairLabel(me: Me, permanent: boolean): string {
  return permanent
    ? fmtTtlPair(permanentUnreadTtlSecs(me), permanentReadTtlSecs(me))
    : fmtTtlPair(unreadTtlSecs(me), readTtlSecs(me));
}

export function lockLabel(me: Me): string {
  return fmtDuration(lockDurationSecs(me));
}

export function lockLongLabel(me: Me): string {
  return fmtDurationLong(lockDurationSecs(me));
}

export function maxLockLabel(me: Me): string {
  return fmtDuration(maxLockHorizonSecs(me));
}

export function maxLockLongLabel(me: Me): string {
  return fmtDurationLong(maxLockHorizonSecs(me));
}

export function tombstoneLongLabel(me: Me): string {
  return fmtDurationLong(tombstoneTtlSecs(me));
}
