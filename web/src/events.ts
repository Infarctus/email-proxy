import { state } from './state';
import { toast } from './toast';
import { openInbox } from './inbox';
import { loadAddresses } from './sidebar';
import type { SsePayload } from './types';

export function clearSseRefresh(): void {
  if (state.sseRefreshTimer) {
    clearTimeout(state.sseRefreshTimer);
    state.sseRefreshTimer = null;
  }
  state.pendingRefreshInbox = false;
  state.pendingForceHeader = false;
}

export function scheduleSseRefresh(refreshInbox = false, forceHeader = false): void {
  if (refreshInbox) state.pendingRefreshInbox = true;
  if (forceHeader) state.pendingForceHeader = true;
  if (state.sseRefreshTimer) clearTimeout(state.sseRefreshTimer);
  state.sseRefreshTimer = setTimeout(() => {
    state.sseRefreshTimer = null;
    const shouldRefreshInbox = state.pendingRefreshInbox;
    const forceHeaderRebuild = state.pendingForceHeader;
    state.pendingRefreshInbox = false;
    state.pendingForceHeader = false;
    loadAddresses().catch(() => {});
    if (shouldRefreshInbox && state.currentLocalPart) {
      openInbox(state.currentLocalPart, true, forceHeaderRebuild);
    }
  }, 250);
}

export function closeEvents(): void {
  clearSseRefresh();
  if (state.es) {
    state.es.close();
    state.es = null;
    state.esAddress = undefined;
  }
}

export function connectEvents(): void {
  if (document.hidden) return;
  const targetAddr = state.currentLocalPart || '';
  if (state.es && state.esAddress === targetAddr) return;
  closeEvents();
  state.esAddress = targetAddr;
  state.esConnectedOnce = false;
  state.esErrors = 0;

  const url = targetAddr ? `/api/events?address=${encodeURIComponent(targetAddr)}` : '/api/events';
  const es = new EventSource(url);
  state.es = es;

  es.addEventListener('ready', () => {
    state.esErrors = 0;
    if (state.esConnectedOnce) {
      scheduleSseRefresh(!!state.currentLocalPart, false);
    }
    state.esConnectedOnce = true;
  });

  es.addEventListener('mail', (e: MessageEvent) => {
    let lp = '';
    try { lp = (JSON.parse(e.data) as SsePayload).local_part || ''; } catch {}
    const refreshInbox = !!(state.currentLocalPart && (!lp || lp === state.currentLocalPart));
    scheduleSseRefresh(refreshInbox, false);
  });

  es.addEventListener('forwarded', (e: MessageEvent) => {
    let lp = '';
    try { lp = (JSON.parse(e.data) as SsePayload).local_part || ''; } catch {}
    const refreshInbox = !!(state.currentLocalPart && lp === state.currentLocalPart);
    scheduleSseRefresh(refreshInbox, refreshInbox);
    if (lp) toast(`Forwarded incoming mail for ${lp}@${state.me!.domain}`);
  });

  es.addEventListener('sync', () => {
    scheduleSseRefresh(!!state.currentLocalPart, false);
  });

  es.addEventListener('error', async () => {
    state.esErrors += 1;
    if (state.esErrors < 2) return;
    try {
      const probe = await fetch('/api/me', { credentials: 'same-origin', redirect: 'manual' });
      if (probe.type === 'opaqueredirect' || probe.status === 401 || probe.status === 403) {
        closeEvents();
        location.reload();
      }
    } catch {}
  });
}

export function initVisibilityWatcher(): void {
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      closeEvents();
    } else {
      loadAddresses().catch(() => {});
      if (state.currentLocalPart) openInbox(state.currentLocalPart, true);
      connectEvents();
    }
  });
}
