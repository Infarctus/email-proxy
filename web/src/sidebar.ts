import { state } from './state';
import { mustEl, esc } from './dom';
import { fmtAgo, fmtRemaining } from './format';
import { copyText } from './toast';
import { api } from './api';
import { actions } from './actions';
import { ttlPairLabel } from './config';
import type { AddressView, AddressesResponse } from './types';

export async function loadAddresses(): Promise<void> {
  const data = await api<AddressesResponse>('/api/addresses');
  state.permanent = data.permanent || [];
  state.locked = data.locked || data.addresses || [];
  renderSidebar();
}

export function renderAddrCard(a: AddressView): string {
  const emailFeature = !!(state.me && state.me.email_forwarding_enabled);
  const discordFeature = !!(state.me && state.me.discord_forwarding_enabled);
  const anyFwdFeature = emailFeature || discordFeature;
  const emailActive = emailFeature && a.forward_email_enabled;
  const discordActive = discordFeature && a.forward_webhook_enabled;
  const fwdActive = emailActive || discordActive;
  const noStore = fwdActive && !a.forward_keep_copy;
  const fwdBadges: string[] = [];
  if (emailActive) fwdBadges.push('Email');
  if (discordActive) fwdBadges.push('Discord');

  const statusLine = noStore
    ? `<span class="badge perm">No-copy → ${esc(fwdBadges.join('+'))}</span>`
    : `<span>${a.unread_count > 0 ? `<span class="badge unread">${a.unread_count} unread</span> ` : ''}<span class="badge">${a.message_count} msg</span>${fwdActive ? ` <span class="badge perm">→ ${esc(fwdBadges.join('+'))}</span>` : ''}</span>`;

  const permTtl = state.me ? ttlPairLabel(state.me, true) : '7d / 24h';
  const rightMeta = anyFwdFeature && a.last_forward_error
    ? `<span class="badge err" title="${esc(a.last_forward_error)}">Fwd err</span>`
    : a.is_permanent
      ? (fwdActive && a.last_forward_at ? `<span>fwd ${fmtAgo(a.last_forward_at)}</span>` : `<span>${esc(permTtl)}</span>`)
      : `<span>${fmtRemaining(a.locked_until)} left</span>`;

  return `
      <div class="addr-card ${state.currentLocalPart === a.local_part ? 'active' : ''}" data-lp="${esc(a.local_part)}">
        <div class="addr-top">
          <span class="addr-email">${esc(a.email)}</span>
          <button type="button" class="small copy-addr-btn" data-copy="${esc(a.email)}" title="Copy address">Copy</button>
        </div>
        <div class="addr-meta">
          ${statusLine}
          ${rightMeta}
        </div>
      </div>
    `;
}

export function bindCardEvents(container: HTMLElement): void {
  container.querySelectorAll('.addr-card').forEach((el) => {
    el.addEventListener('click', (e) => {
      if ((e.target as HTMLElement).closest('.copy-addr-btn')) return;
      actions.openInbox((el as HTMLElement).dataset.lp as string);
    });
  });
  container.querySelectorAll('.copy-addr-btn').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      copyText((btn as HTMLElement).dataset.copy as string);
    });
  });
}

export function renderSidebar(): void {
  const maxPerm = state.me ? state.me.permanent_slots_max : 5;
  mustEl('perm-section').hidden = maxPerm < 1;
  mustEl('perm-count').textContent = `${state.permanent.length} / ${maxPerm}`;
  (mustEl('open-perm-modal-btn') as HTMLButtonElement).disabled = state.permanent.length >= maxPerm;

  const permList = mustEl('perm-list');
  if (!state.permanent.length) {
    permList.innerHTML = '<div class="empty" style="padding:14px 8px;font-size:12px">No permanent addresses yet.</div>';
  } else {
    permList.innerHTML = state.permanent.map(renderAddrCard).join('');
    bindCardEvents(permList);
  }

  mustEl('locked-count').textContent = String(state.locked.length);
  const lockedList = mustEl('locked-list');
  if (!state.locked.length) {
    lockedList.innerHTML = '<div class="empty" style="padding:14px 8px;font-size:12px">No temporary locked addresses.</div>';
  } else {
    lockedList.innerHTML = state.locked.map(renderAddrCard).join('');
    bindCardEvents(lockedList);
  }
}
