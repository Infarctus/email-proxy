import { state } from './state';
import { $, esc } from './dom';
import { fmtRemaining, fmtTime } from './format';
import { toast } from './toast';
import { api } from './api';
import { renderReader } from './reader';
import { loadAddresses } from './sidebar';
import type { MessageDetail } from './types';

export function renderMessageList(): void {
  const el = $('msg-list');
  if (!el || !state.currentAddress) return;
  const addr = state.currentAddress;
  if (!state.messages.length) {
    const noStore = (addr.forward_email_enabled || addr.forward_webhook_enabled) && !addr.forward_keep_copy;
    el.innerHTML = noStore
      ? `<div class="empty"><strong>Forward &amp; delete (no copy)</strong><span>Incoming mail to <code>${esc(addr.email)}</code> is forwarded without storing locally.</span></div>`
      : `<div class="empty"><strong>Waiting for mail…</strong><span>Send an email to <code>${esc(addr.email)}</code> and it will appear here automatically.</span></div>`;
    return;
  }
  el.innerHTML = state.messages.map((m) => {
    const unread = !m.first_read_at;
    const active = m.id === state.selectedMsgId;
    return `
        <div class="msg-item ${unread ? 'unread' : ''} ${active ? 'active' : ''}" data-id="${esc(m.id)}">
          <div class="msg-row">
            <span class="msg-from">${esc(m.header_from)}</span>
            <span class="badge ${unread ? 'unread' : ''}">${unread ? 'Unread' : 'Read'}</span>
          </div>
          <div class="msg-subject">${esc(m.subject)}</div>
          <div class="msg-snippet">${esc(m.snippet || '(empty preview)')}</div>
          <div class="msg-foot">
            <span>${fmtTime(m.received_at)}${m.has_attachments ? ' · 📎' : ''}</span>
            <span>expires in ${fmtRemaining(m.expires_at)}</span>
          </div>
        </div>
      `;
  }).join('');

  el.querySelectorAll('.msg-item').forEach((item) => {
    item.addEventListener('click', () => openMessage((item as HTMLElement).dataset.id as string));
  });
}

export async function openMessage(msgId: string): Promise<void> {
  const seq = ++state.msgSeq;
  const startLocalPart = state.currentLocalPart;
  try {
    const detail = await api<MessageDetail>(`/api/messages/${encodeURIComponent(msgId)}/read`, { method: 'POST' });
    if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
    state.selectedMsgId = detail.id;
    state.selectedMsg = detail;
    state.viewMode = detail.html_srcdoc ? 'html' : 'text';
    state.loadRemoteImages = false;
    state.renderedMsgId = null;
    state.renderedFrameKey = null;

    const idx = state.messages.findIndex((m) => m.id === detail.id);
    if (idx !== -1) {
      state.messages[idx].first_read_at = detail.first_read_at;
      state.messages[idx].expires_at = detail.expires_at;
    }
    renderMessageList();
    renderReader();
    loadAddresses();
  } catch (err) {
    if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
    toast((err as Error).message, true);
  }
}
