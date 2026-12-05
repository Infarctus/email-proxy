import { state } from './state';
import { toast } from './toast';

// Dependency inversion: the SSE owner (`events.ts`) registers this once via
// `main.ts`, so `api` never has to import the event stream (which would recreate
// the old api → events → inbox → api cycle).
let onSessionExpired: (() => void) | null = null;

export function setSessionExpiredHandler(fn: () => void): void {
  onSessionExpired = fn;
}

export function passwordMode(): boolean {
  return !!(state.me && state.me.auth_mode === 'none');
}

export function passwordForPath(path: string): Record<string, string> {
  if (!passwordMode()) return {};
  let lp: string | null = null;
  const m = path.match(/^\/api\/addresses\/([^/?]+)(?:[/?]|$)/);
  if (m && m[1] !== 'generate') lp = decodeURIComponent(m[1]);
  else if (path.startsWith('/api/messages/')) lp = state.currentLocalPart;
  if (!lp) return {};
  const pw = state.addrPasswords.get(lp);
  return pw ? { 'X-Inbox-Password': pw } : {};
}

export async function api<T>(path: string, opts: RequestInit = {}): Promise<T> {
  const { headers, ...rest } = opts;
  const res = await fetch(path, {
    credentials: 'same-origin',
    redirect: 'manual',
    ...rest,
    headers: rest.body
      ? { 'Content-Type': 'application/json', ...passwordForPath(path), ...(headers as Record<string, string> | undefined) }
      : { ...passwordForPath(path), ...(headers as Record<string, string> | undefined) },
  });
  if (res.type === 'opaqueredirect' || res.status === 401) {
    onSessionExpired?.();
    location.reload();
    throw new Error('Session expired — redirecting to login');
  }
  if (res.status === 204) return null as T;
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) throw new Error((data as { error?: string }).error || `HTTP ${res.status}`);
  return data as T;
}

export function secureDownload(path: string, filename: string): void {
  const pw = state.currentLocalPart ? state.addrPasswords.get(state.currentLocalPart) : null;
  fetch(path, { credentials: 'same-origin', redirect: 'manual', headers: pw ? { 'X-Inbox-Password': pw } : {} })
    .then((res) => {
      if (res.type === 'opaqueredirect' || res.status === 401) {
        onSessionExpired?.();
        location.reload();
        throw new Error('Session expired — redirecting to login');
      }
      if (!res.ok) throw new Error(`Download failed (HTTP ${res.status})`);
      return res.blob();
    })
    .then((blob) => {
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    })
    .catch((err: Error) => toast(err.message, true));
}
