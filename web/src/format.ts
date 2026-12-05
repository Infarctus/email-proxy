// Leaf module: no imports.

const DURATION_UNITS: ReadonlyArray<readonly [number, string, string]> = [
  [86400, 'd', 'day'],
  [3600, 'h', 'hour'],
  [60, 'm', 'minute'],
  [1, 's', 'second'],
];

function durationParts(secs: number): Array<[number, string, string]> {
  let rest = Math.max(0, Math.round(Number.isFinite(secs) ? secs : 0));
  // Keep sub-2-day durations in hours (`24h`, `36h`) so a 24-hour read TTL does
  // not collapse into `1d`; switch to days once the value is at least 2 days.
  const units = rest < 2 * 86400 ? DURATION_UNITS.slice(1) : DURATION_UNITS;
  const parts: Array<[number, string, string]> = [];
  for (const [size, short, long] of units) {
    const n = Math.floor(rest / size);
    if (n > 0) {
      parts.push([n, short, long]);
      rest -= n * size;
    }
  }
  return parts;
}

/**
 * Compact human duration for badges/buttons: `90d`, `7d`, `24h`, `30m`, `45s`,
 * `2d 12h`. Zero-valued units are never printed, so a custom sub-day TTL cannot
 * render as `0d` (and a sub-hour one cannot render as `0h`).
 */
export function fmtDuration(secs: number): string {
  const parts = durationParts(secs);
  if (!parts.length) return '0s';
  return parts.slice(0, 2).map(([n, short]) => `${n}${short}`).join(' ');
}

/** Long human duration for prose/confirmations: `90 days`, `24 hours`, `30 minutes`. */
export function fmtDurationLong(secs: number): string {
  const parts = durationParts(secs);
  if (!parts.length) return '0 seconds';
  return parts
    .slice(0, 2)
    .map(([n, , long]) => `${n} ${long}${n === 1 ? '' : 's'}`)
    .join(' ');
}

/** `unread / read` TTL pair used by badges and settings copy. */
export function fmtTtlPair(unreadSecs: number, readSecs: number): string {
  return `${fmtDuration(unreadSecs)} / ${fmtDuration(readSecs)}`;
}

export function fmtRemaining(epochSecs: number | null): string {
  if (epochSecs == null || !Number.isFinite(epochSecs)) return '—';
  const diff = epochSecs - Math.floor(Date.now() / 1000);
  if (diff <= 0) return 'expired';
  const d = Math.floor(diff / 86400);
  const h = Math.floor((diff % 86400) / 3600);
  const m = Math.floor((diff % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${Math.max(1, m)}m`;
}

export function fmtAgo(epochSecs: number): string {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - epochSecs);
  if (diff < 60) return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function fmtTime(epochSecs: number): string {
  return new Date(epochSecs * 1000).toLocaleString(undefined, {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  });
}

export function fmtSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
