import { state } from './state';
import { $, esc } from './dom';
import { fmtRemaining, fmtSize, fmtTime } from './format';
import { toast } from './toast';
import { api, passwordMode, secureDownload } from './api';
import { renderMessageList } from './messages';
import { openInbox } from './inbox';
import { loadAddresses } from './sidebar';
import type { ExtendMessageResponse, HtmlResponse } from './types';

export async function enableRemoteImages(): Promise<void> {
  const m = state.selectedMsg;
  if (!m) return;
  const seq = ++state.msgSeq;
  const startLocalPart = state.currentLocalPart;
  if (!m._remoteSrcdoc) {
    try {
      const res = await api<HtmlResponse>(`/api/messages/${encodeURIComponent(m.id)}/html?remote=1`);
      if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
      m._remoteSrcdoc = res.html_srcdoc;
    } catch (err) {
      if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
      toast((err as Error).message, true);
      return;
    }
  }
  if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
  state.loadRemoteImages = true;
  updateReaderControlsAndViews();
}

export function renderReader(): void {
  const pane = $('reader-pane');
  if (!pane) return;
  const m = state.selectedMsg;
  if (!m) {
    state.renderedMsgId = null;
    state.renderedFrameKey = null;
    const isPerm = state.currentAddress && state.currentAddress.is_permanent;
    const readHours = state.me
      ? (isPerm ? state.me.permanent_read_ttl_hours : state.me.read_ttl_hours)
      : (isPerm ? 24 : 4);
    pane.innerHTML = `<div class="empty"><strong>Select a message to read</strong><span>Opening a message starts its ${readHours}-hour read countdown.</span></div>`;
    return;
  }

  const hasHtml = !!m.html_srcdoc;
  const hasText = !!m.text_body;
  const extendLabel = m.unread_ttl_secs >= 86400 * 2
    ? `${Math.round(m.unread_ttl_secs / 86400)}d`
    : `${Math.round(m.unread_ttl_secs / 3600)}h`;

  const attsHtml = m.attachments && m.attachments.length
    ? `<div class="attachments"><span style="font-size:12px;color:var(--dim)">Attachments:</span>${m.attachments.map((a) =>
        `<a class="att-chip" href="/api/messages/${encodeURIComponent(m.id)}/attachments/${a.index}" download="${esc(a.filename)}">📎 ${esc(a.filename)} <span style="color:var(--dim)">(${fmtSize(a.size)})</span></a>`
      ).join('')}</div>`
    : '';

  pane.innerHTML = `
      <div class="reader-head">
        <h2 class="reader-subject">${esc(m.subject)}</h2>
        <dl class="reader-meta">
          <dt>From</dt><dd>${esc(m.header_from)} <span style="color:var(--dim)">(envelope: ${esc(m.envelope_from || '<>')})</span></dd>
          <dt>To</dt><dd>${esc(m.header_to)} <span style="color:var(--dim)">(envelope: ${esc(m.envelope_to)})</span></dd>
          <dt>Received</dt><dd>${fmtTime(m.received_at)} · ${fmtSize(m.size_bytes)} · <span class="badge warn" id="reader-expires-badge">expires in ${fmtRemaining(m.expires_at)}</span></dd>
        </dl>
        <div class="reader-toolbar">
          ${hasHtml && hasText ? `
            <button type="button" class="small" id="mode-html">HTML</button>
            <button type="button" class="small" id="mode-text">Plain text</button>
          ` : ''}
          ${hasHtml ? '<button type="button" class="small" id="theme-toggle-btn"></button>' : ''}
          ${hasHtml && m.blocked_remote_images ? '<button type="button" class="small" id="hide-remote-btn" hidden>Block remote images</button>' : ''}
          <button type="button" class="small" id="extend-msg-btn" title="Extend this message expiry to ${extendLabel} from now">Extend to ${extendLabel}</button>
          <a class="att-chip" href="/api/messages/${encodeURIComponent(m.id)}/raw" download="${esc(m.id)}.eml">Download .eml</a>
          <button type="button" class="small danger" id="del-msg-btn" style="margin-left:auto">Delete</button>
        </div>
      </div>
      ${hasHtml && m.blocked_remote_images ? `
        <div class="remote-banner" id="remote-banner">
          <span>🛡️ To protect your privacy, ${m.blocked_remote_image_count || 1} remote image${m.blocked_remote_image_count === 1 ? '' : 's'} ${m.blocked_remote_image_count === 1 ? 'was' : 'were'} blocked.</span>
          <button type="button" class="small" id="load-remote-btn">Load remote images</button>
        </div>
      ` : ''}
      <div class="reader-body" id="reader-body"></div>
      ${attsHtml}
    `;

  const bodyHost = $('reader-body');
  if (hasHtml) {
    const iframe = document.createElement('iframe');
    iframe.id = 'mail-iframe';
    iframe.className = 'mail-frame';
    iframe.setAttribute('sandbox', 'allow-popups allow-popups-to-escape-sandbox');
    iframe.setAttribute('referrerpolicy', 'no-referrer');
    bodyHost.appendChild(iframe);
  }
  if (hasText || !hasHtml) {
    const pre = document.createElement('pre');
    pre.id = 'mail-pre';
    pre.className = 'mail-text';
    pre.textContent = m.text_body || '(empty message body)';
    bodyHost.appendChild(pre);
  }

  state.renderedMsgId = m.id;
  state.renderedFrameKey = null;

  const htmlBtn = $('mode-html');
  const textBtn = $('mode-text');
  if (htmlBtn) htmlBtn.addEventListener('click', () => { state.viewMode = 'html'; updateReaderControlsAndViews(); });
  if (textBtn) textBtn.addEventListener('click', () => { state.viewMode = 'text'; updateReaderControlsAndViews(); });

  const themeBtn = $('theme-toggle-btn');
  if (themeBtn) themeBtn.addEventListener('click', () => {
    state.mailTheme = state.mailTheme === 'dark' ? 'light' : 'dark';
    updateReaderControlsAndViews();
  });

  const loadRemoteBtn = $('load-remote-btn');
  if (loadRemoteBtn) loadRemoteBtn.addEventListener('click', () => { enableRemoteImages(); });

  const hideRemoteBtn = $('hide-remote-btn');
  if (hideRemoteBtn) hideRemoteBtn.addEventListener('click', () => {
    state.loadRemoteImages = false;
    updateReaderControlsAndViews();
  });

  const extendMsgBtn = $('extend-msg-btn');
  if (extendMsgBtn) extendMsgBtn.addEventListener('click', async () => {
    (extendMsgBtn as HTMLButtonElement).disabled = true;
    try {
      const res = await api<ExtendMessageResponse>(`/api/messages/${encodeURIComponent(m.id)}/extend`, { method: 'POST' });
      m.expires_at = res.expires_at;
      const idx = state.messages.findIndex((item) => item.id === m.id);
      if (idx !== -1) state.messages[idx].expires_at = res.expires_at;
      const badge = $('reader-expires-badge');
      if (badge) badge.textContent = `expires in ${fmtRemaining(res.expires_at)}`;
      renderMessageList();
      toast(`Extended message — ${fmtRemaining(res.expires_at)} left`);
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      (extendMsgBtn as HTMLButtonElement).disabled = false;
    }
  });

  $('del-msg-btn').addEventListener('click', async () => {
    try {
      await api(`/api/messages/${encodeURIComponent(m.id)}`, { method: 'DELETE' });
      state.msgSeq += 1;
      toast('Message deleted');
      state.selectedMsgId = null;
      state.selectedMsg = null;
      state.renderedMsgId = null;
      state.renderedFrameKey = null;
      renderReader();
      await Promise.all([openInbox(state.currentLocalPart!), loadAddresses()]);
    } catch (err) { toast((err as Error).message, true); }
  });

  if (passwordMode() && state.currentLocalPart && state.addrPasswords.has(state.currentLocalPart)) {
    pane.querySelectorAll('a.att-chip[href^="/api/messages/"]').forEach((a) => {
      a.addEventListener('click', (e) => {
        e.preventDefault();
        secureDownload((a as HTMLAnchorElement).getAttribute('href') as string, (a as HTMLAnchorElement).getAttribute('download') || 'file');
      });
    });
  }

  updateReaderControlsAndViews();
}

export function updateReaderControlsAndViews(): void {
  const m = state.selectedMsg;
  if (!m || state.renderedMsgId !== m.id) return;

  const hasHtml = !!m.html_srcdoc;
  const showHtml = state.viewMode === 'html' && hasHtml;

  const htmlBtn = $('mode-html');
  const textBtn = $('mode-text');
  if (htmlBtn) htmlBtn.classList.toggle('primary', showHtml);
  if (textBtn) textBtn.classList.toggle('primary', !showHtml);

  const themeBtn = $('theme-toggle-btn');
  if (themeBtn) {
    themeBtn.hidden = !showHtml;
    themeBtn.textContent = state.mailTheme === 'dark' ? 'Light paper' : 'Dark mail';
  }

  const banner = $('remote-banner');
  if (banner) banner.hidden = !(showHtml && m.blocked_remote_images && !state.loadRemoteImages);

  const hideRemoteBtn = $('hide-remote-btn');
  if (hideRemoteBtn) hideRemoteBtn.hidden = !(showHtml && m.blocked_remote_images && state.loadRemoteImages);

  const iframe = $('mail-iframe') as HTMLIFrameElement | null;
  const pre = $('mail-pre');
  if (iframe) {
    iframe.hidden = !showHtml;
    iframe.classList.toggle('light', state.mailTheme === 'light');
    const frameKey = `${m.id}:${state.mailTheme}:${state.loadRemoteImages ? '1' : '0'}`;
    if (state.renderedFrameKey !== frameKey) {
      const rawDoc = (state.loadRemoteImages && m._remoteSrcdoc) ? m._remoteSrcdoc : m.html_srcdoc as string;
      iframe.srcdoc = state.mailTheme === 'light'
        ? rawDoc.replace('class="theme-dark"', 'class="theme-light"')
        : rawDoc;
      state.renderedFrameKey = frameKey;
    }
  }
  if (pre) pre.hidden = showHtml;
}
