import { state } from './state';
import { el, mustEl, esc } from './dom';
import { fmtDuration, fmtRemaining } from './format';
import { toast, copyText } from './toast';
import { api, passwordMode } from './api';
import { askPassword } from './password';
import { actions } from './actions';
import {
  lockLabel,
  lockLongLabel,
  maxLockLabel,
  maxLockLongLabel,
  permanentReadTtlSecs,
  permanentUnreadTtlSecs,
  readTtlSecs,
  tombstoneLongLabel,
  tombstoneTtlSecs,
  unreadTtlSecs,
} from './config';
import type { AddressView, ExtendAddressResponse, InboxResponse, Me } from './types';

// Private to this module.
const PW_GATE_ERRORS = new Set(['Password required', 'Incorrect password']);

export async function loadMe(): Promise<void> {
  state.me = await api<Me>('/api/me');
  const me = state.me as Me;
  mustEl('user-name').textContent = me.name;
  mustEl('domain-suffix').textContent = me.domain;
  mustEl('perm-domain-suffix').textContent = me.domain;
  document.querySelectorAll('.js-domain').forEach((el) => { el.textContent = me.domain; });
  document.querySelectorAll('.js-lock-days').forEach((node) => { node.textContent = lockLabel(me); });
  document.querySelectorAll('.js-perm-max').forEach((el) => { el.textContent = String(me.permanent_slots_max); });
  document.querySelectorAll('.js-perm-unread').forEach((node) => { node.textContent = fmtDuration(permanentUnreadTtlSecs(me)); });
  document.querySelectorAll('.js-perm-read').forEach((node) => { node.textContent = fmtDuration(permanentReadTtlSecs(me)); });
  document.querySelectorAll('.js-temp-unread').forEach((node) => { node.textContent = fmtDuration(unreadTtlSecs(me)); });
  document.querySelectorAll('.js-temp-read').forEach((node) => { node.textContent = fmtDuration(readTtlSecs(me)); });
  const intro = el('intro-title');
  if (intro && me.auth_mode === 'none') {
    intro.textContent = 'Open any inbox or generate a random address. Locking an address protects its mail behind a password.';
  }
  const anyFwd = me.email_forwarding_enabled || me.discord_forwarding_enabled;
  mustEl('open-settings-btn').hidden = !anyFwd;
  const introFwd = el('intro-forwarding-hint');
  if (introFwd) introFwd.hidden = !anyFwd;
}

function addressHeaderSig(addr: AddressView | null, msgCount: number): string {
  if (!addr) return '';
  return JSON.stringify([
    addr.local_part,
    addr.is_permanent,
    addr.locked,
    addr.locked_until,
    addr.forward_email_enabled,
    addr.forward_webhook_enabled,
    addr.forward_keep_copy,
    addr.forward_email_override,
    addr.forward_webhook_override_masked,
    addr.effective_forward_email,
    addr.effective_forward_email_verified,
    addr.effective_forward_webhook_masked,
    addr.last_forward_at,
    addr.last_forward_error,
    msgCount > 0,
  ]);
}

export async function openInbox(rawInput: string, silent = false, forceHeaderRebuild = false): Promise<void> {
  let lp = rawInput.trim().toLowerCase();
  if (lp.includes('@')) lp = lp.split('@')[0];
  if (!lp) return;

  const seq = ++state.inboxSeq;
  try {
    let data: InboxResponse;
    try {
      data = await api<InboxResponse>(`/api/addresses/${encodeURIComponent(lp)}`);
    } catch (err) {
      if (silent || !passwordMode() || !PW_GATE_ERRORS.has((err as Error).message)) throw err;
      const pw = await askPassword({
        title: 'Unlock address',
        hint: `${lp}@${state.me!.domain} is protected by a password. Enter it to open this inbox.`,
        submit: 'Unlock',
      });
      if (pw === null) throw err;
      state.addrPasswords.set(lp, pw);
      try {
        data = await api<InboxResponse>(`/api/addresses/${encodeURIComponent(lp)}`);
      } catch (retryErr) {
        if (PW_GATE_ERRORS.has((retryErr as Error).message)) {
          state.addrPasswords.delete(lp);
        }
        throw retryErr;
      }
    }
    if (seq !== state.inboxSeq) return;
    const switched = state.currentLocalPart !== data.address.local_part;
    const prevSig = addressHeaderSig(state.currentAddress, state.messages.length);
    let selectedVanished = false;

    state.currentLocalPart = data.address.local_part;
    state.currentAddress = data.address;
    state.messages = data.messages || [];

    if (switched) {
      state.msgSeq += 1;
      state.selectedMsgId = null;
      state.selectedMsg = null;
      state.renderedMsgId = null;
      state.renderedFrameKey = null;
      state.showOverrides = false;
    } else if (state.selectedMsgId && !state.messages.some((m) => m.id === state.selectedMsgId)) {
      state.msgSeq += 1;
      state.selectedMsgId = null;
      state.selectedMsg = null;
      state.renderedMsgId = null;
      state.renderedFrameKey = null;
      selectedVanished = true;
    }

    history.replaceState(null, '', `#${encodeURIComponent(state.currentLocalPart)}`);
    actions.renderSidebar();

    const nextSig = addressHeaderSig(state.currentAddress, state.messages.length);
    if (switched || !el('inbox-header')) {
      renderInboxShell();
    } else {
      if (forceHeaderRebuild || prevSig !== nextSig) {
        renderInboxHeader();
        actions.renderForwardBar();
      }
      const countEl = el('inbox-msg-count');
      if (countEl) {
        countEl.textContent = `${state.messages.length} message${state.messages.length === 1 ? '' : 's'}`;
      }
      actions.renderMessageList();
      if (selectedVanished) actions.renderReader();
    }

    if (switched) actions.connectEvents();
  } catch (err) {
    if (seq !== state.inboxSeq) return;
    if (!silent) toast((err as Error).message, true);
  }
}

export function renderInboxShell(): void {
  const main = mustEl('main-pane');
  main.innerHTML = `
      <div class="inbox-header" id="inbox-header"></div>
      <div id="forward-bar-host"></div>
      <div class="split">
        <div class="msg-list" id="msg-list"></div>
        <div class="reader" id="reader-pane"></div>
      </div>
    `;
  renderInboxHeader();
  actions.renderForwardBar();
  actions.renderMessageList();
  actions.renderReader();
}

export function renderInboxHeader(): void {
  const header = el('inbox-header');
  const addr = state.currentAddress;
  if (!header || !addr) return;

  const maxPerm = state.me ? state.me.permanent_slots_max : 5;
  const canPromote = addr.locked && !addr.is_permanent && state.permanent.length < maxPerm;

  const emailFeature = !!(state.me && state.me.email_forwarding_enabled);
  const discordFeature = !!(state.me && state.me.discord_forwarding_enabled);
  const fwdActive = (emailFeature && addr.forward_email_enabled) || (discordFeature && addr.forward_webhook_enabled);
  const noStore = fwdActive && !addr.forward_keep_copy;
  const statusBadge = addr.is_permanent
    ? `<span class="badge perm">Permanent · ${noStore ? 'Forward & delete (no copy)' : `${fmtDuration(permanentUnreadTtlSecs(state.me!))} unread / ${fmtDuration(permanentReadTtlSecs(state.me!))} read`}</span>`
    : addr.locked
      ? `<span class="badge locked">Locked · ${fmtRemaining(addr.locked_until)} left${noStore ? ' · No copy' : ''}</span>`
      : `<span class="badge">Unlocked catch-all</span>`;

  const headerActions = addr.is_permanent
    ? `<button type="button" class="danger" id="delete-addr-btn">Release slot</button>`
    : addr.locked
      ? `
          ${canPromote ? `<button type="button" id="promote-btn" title="Move to one of your ${maxPerm} permanent slots">Make permanent</button>` : ''}
          <button type="button" id="extend-btn" title="Refresh lock back to ${maxLockLongLabel(state.me!)} from now">Extend to ${maxLockLabel(state.me!)}</button>
          <button type="button" class="danger" id="delete-addr-btn">Delete address</button>
        `
      : `
          <button type="button" class="primary" id="lock-btn">Lock for ${lockLabel(state.me!)}</button>
        `;

  header.innerHTML = `
      <div class="inbox-title-wrap">
        <div class="inbox-address">
          <span>${esc(addr.email)}</span>
          <button type="button" class="small" id="copy-current-btn">Copy</button>
        </div>
        <div class="inbox-sub">
          ${statusBadge}
          <span id="inbox-msg-count">${state.messages.length} message${state.messages.length === 1 ? '' : 's'}</span>
          <span id="live-status" style="display:inline-flex;align-items:center;gap:5px"><span class="dot"></span>Live</span>
        </div>
      </div>
      <div class="inbox-actions">
        <button type="button" id="refresh-btn">Refresh</button>
        ${headerActions}
      </div>
    `;

  mustEl('copy-current-btn').addEventListener('click', () => copyText(addr.email));
  mustEl('refresh-btn').addEventListener('click', () => { openInbox(addr.local_part, false, true); actions.loadAddresses(); });

  const lockBtn = el('lock-btn');
  if (lockBtn) {
    lockBtn.addEventListener('click', async () => {
      try {
        let body: string | null = null;
        let chosenPw: string | null = null;
        if (passwordMode()) {
          const pw = await askPassword({
            title: 'Lock address',
            hint: `Choose a password to protect ${addr.email}. Anyone with this password can read, extend or delete this mailbox — keep it safe.`,
            label: 'New password',
            submit: 'Lock',
          });
          if (pw === null) return;
          chosenPw = pw;
          body = JSON.stringify({ password: pw });
        }
        await api(`/api/addresses/${encodeURIComponent(addr.local_part)}/lock`, { method: 'POST', ...(body ? { body } : {}) });
        if (chosenPw !== null) {
          state.addrPasswords.set(addr.local_part, chosenPw);
        }
        toast(passwordMode()
          ? `Locked ${addr.email} — protected by your password`
          : `Locked ${addr.email} for ${lockLongLabel(state.me!)}`);
        await Promise.all([openInbox(addr.local_part, false, true), actions.loadAddresses()]);
      } catch (err) { toast((err as Error).message, true); }
    });
  }

  const promoteBtn = el('promote-btn');
  if (promoteBtn) {
    promoteBtn.addEventListener('click', async () => {
      try {
        await api(`/api/addresses/${encodeURIComponent(addr.local_part)}/promote`, { method: 'POST' });
        toast(`Promoted ${addr.email} to a permanent slot`);
        await Promise.all([openInbox(addr.local_part, false, true), actions.loadAddresses()]);
      } catch (err) { toast((err as Error).message, true); }
    });
  }

  const extendBtn = el('extend-btn');
  if (extendBtn) {
    extendBtn.addEventListener('click', async () => {
      try {
        const updated = await api<ExtendAddressResponse>(`/api/addresses/${encodeURIComponent(addr.local_part)}/extend`, { method: 'POST' });
        toast(`Extended lock — ${fmtRemaining(updated.locked_until)} left`);
        await Promise.all([openInbox(addr.local_part, false, true), actions.loadAddresses()]);
      } catch (err) { toast((err as Error).message, true); }
    });
  }

  const delBtn = el('delete-addr-btn');
  if (delBtn) {
    delBtn.addEventListener('click', async () => {
      const cooldownNote = tombstoneTtlSecs(state.me!) > 0
        ? ` (It will enter a cooldown of ${tombstoneLongLabel(state.me!)} so other users cannot claim it.)`
        : '';
      const promptMsg = addr.is_permanent
        ? `Release permanent slot ${addr.email} and delete all stored messages inside it?${cooldownNote}`
        : `Delete ${addr.email} and all messages inside it?`;
      if (!confirm(promptMsg)) return;
      try {
        await api(`/api/addresses/${encodeURIComponent(addr.local_part)}`, { method: 'DELETE' });
        const delSeq = ++state.inboxSeq;
        state.msgSeq += 1;
        toast(`Deleted ${addr.email}`);
        state.currentLocalPart = null;
        state.currentAddress = null;
        state.messages = [];
        state.selectedMsgId = null;
        state.selectedMsg = null;
        state.renderedMsgId = null;
        state.renderedFrameKey = null;
        history.replaceState(null, '', '#');
        actions.connectEvents();
        await actions.loadAddresses();
        if (delSeq === state.inboxSeq) {
          mustEl('main-pane').innerHTML = '<div class="empty"><strong>Address deleted.</strong><span>Open or create another address above.</span></div>';
        }
      } catch (err) { toast((err as Error).message, true); }
    });
  }
}
