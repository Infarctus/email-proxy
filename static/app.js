(() => {
  const state = {
    me: null,
    settings: null,
    permanent: [],
    locked: [],
    currentLocalPart: null,
    currentAddress: null,
    messages: [],
    selectedMsgId: null,
    selectedMsg: null,
    viewMode: 'html',
    mailTheme: 'dark',
    loadRemoteImages: false,
    renderedMsgId: null,
    renderedFrameKey: null,
    showOverrides: false,
    es: null,
    esAddress: undefined,
    esConnectedOnce: false,
    esErrors: 0,
    inboxSeq: 0,
    msgSeq: 0,
    sseRefreshTimer: null,
    pendingRefreshInbox: false,
    pendingForceHeader: false,
    addrPasswords: new Map(),
  };

  const $ = id => document.getElementById(id);

  function passwordMode() {
    return !!(state.me && state.me.auth_mode === 'none');
  }

  function passwordForPath(path) {
    if (!passwordMode()) return {};
    let lp = null;
    const m = path.match(/^\/api\/addresses\/([^/?]+)(?:[/?]|$)/);
    if (m && m[1] !== 'generate') lp = decodeURIComponent(m[1]);
    else if (path.startsWith('/api/messages/')) lp = state.currentLocalPart;
    if (!lp) return {};
    const pw = state.addrPasswords.get(lp);
    return pw ? { 'X-Inbox-Password': pw } : {};
  }

  const PW_GATE_ERRORS = new Set(['Password required', 'Incorrect password']);

  function askPassword(opts) {
    return new Promise((resolve) => {
      const dlg = $('pw-modal');
      $('pw-title').textContent = opts.title || 'Address password';
      $('pw-hint').textContent = opts.hint || '';
      $('pw-label').textContent = opts.label || 'Password';
      $('submit-pw-btn').textContent = opts.submit || 'Unlock';
      const input = $('pw-input');
      input.value = opts.initial || '';
      let settled = false;
      const done = (val) => {
        if (settled) return;
        settled = true;
        cleanup();
        try { dlg.close(); } catch {}
        resolve(val);
      };
      const onSubmit = (e) => { e.preventDefault(); done(input.value); };
      const onCancel = () => done(null);
      function cleanup() {
        $('pw-form').removeEventListener('submit', onSubmit);
        $('cancel-pw-btn').removeEventListener('click', onCancel);
        $('close-pw-btn').removeEventListener('click', onCancel);
        dlg.removeEventListener('close', onCancel);
      }
      $('pw-form').addEventListener('submit', onSubmit);
      $('cancel-pw-btn').addEventListener('click', onCancel);
      $('close-pw-btn').addEventListener('click', onCancel);
      dlg.addEventListener('close', onCancel);
      dlg.showModal();
      input.focus();
    });
  }

  function secureDownload(path, filename) {
    const pw = state.currentLocalPart ? state.addrPasswords.get(state.currentLocalPart) : null;
    fetch(path, { credentials: 'same-origin', redirect: 'manual', headers: pw ? { 'X-Inbox-Password': pw } : {} })
      .then(res => {
        if (!res.ok) throw new Error(`Download failed (HTTP ${res.status})`);
        return res.blob();
      })
      .then(blob => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
      })
      .catch(err => toast(err.message, true));
  }

  function toast(msg, isErr = false) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.toggle('err', isErr);
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 3200);
  }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  function fmtRemaining(epochSecs) {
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

  function fmtAgo(epochSecs) {
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - epochSecs);
    if (diff < 60) return 'just now';
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  }

  function fmtTime(epochSecs) {
    return new Date(epochSecs * 1000).toLocaleString(undefined, {
      month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
    });
  }

  function fmtSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  async function api(path, opts = {}) {
    const { headers, ...rest } = opts;
    const res = await fetch(path, {
      credentials: 'same-origin',
      redirect: 'manual',
      ...rest,
      headers: rest.body
        ? { 'Content-Type': 'application/json', ...passwordForPath(path), ...(headers || {}) }
        : { ...passwordForPath(path), ...(headers || {}) },
    });
    if (res.type === 'opaqueredirect' || res.status === 401) {
      closeEvents();
      location.reload();
      throw new Error('Session expired — redirecting to login');
    }
    if (res.status === 204) return null;
    const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast(`Copied ${text}`);
    } catch {
      toast('Copy failed — select manually', true);
    }
  }

  async function loadMe() {
    state.me = await api('/api/me');
    $('user-name').textContent = state.me.name;
    $('domain-suffix').textContent = state.me.domain;
    $('perm-domain-suffix').textContent = state.me.domain;
    document.querySelectorAll('.js-domain').forEach((el) => { el.textContent = state.me.domain; });
    document.querySelectorAll('.js-lock-days').forEach((el) => { el.textContent = String(state.me.lock_days); });
    document.querySelectorAll('.js-perm-max').forEach((el) => { el.textContent = String(state.me.permanent_slots_max); });
    document.querySelectorAll('.js-perm-unread').forEach((el) => { el.textContent = String(state.me.permanent_unread_ttl_days); });
    document.querySelectorAll('.js-perm-read').forEach((el) => { el.textContent = String(state.me.permanent_read_ttl_hours); });
    document.querySelectorAll('.js-temp-unread').forEach((el) => { el.textContent = String(state.me.unread_ttl_hours); });
    document.querySelectorAll('.js-temp-read').forEach((el) => { el.textContent = String(state.me.read_ttl_hours); });
    const intro = $('intro-title');
    if (intro && state.me.auth_mode === 'none') {
      intro.textContent = 'Open any inbox or generate a random address. Locking an address protects its mail behind a password.';
    }
  }

  async function loadSettings() {
    state.settings = await api('/api/settings');
    syncSettingsModal();
  }

  function syncSettingsModal() {
    const s = state.settings;
    if (!s) return;
    $('set-email').value = s.default_forward_email || '';
    $('set-webhook').value = '';
    $('saved-webhook-status').textContent = s.default_forward_webhook_set
      ? `Saved: ${s.default_forward_webhook_masked}`
      : 'No default Discord webhook configured.';
    $('relay-warning').hidden = !!s.smtp_relay_configured;
    const fromLabel = s.relay_from || (state.me ? `forward@${state.me.domain}` : 'forward@example.com');
    $('relay-quota-hint').textContent = s.smtp_relay_configured
      ? `Sender: ${fromLabel} · Daily relay usage: ${s.daily_relay_used} / ${s.daily_relay_limit}`
      : `Sender: ${fromLabel} · Email relay activates once SMTP_RELAY_HOST is configured.`;
    $('clear-email-btn').disabled = !s.default_forward_email;
    $('test-email-btn').disabled = !s.default_forward_email || !s.smtp_relay_configured;
    $('clear-webhook-btn').disabled = !s.default_forward_webhook_set;
    $('test-webhook-btn').disabled = !s.default_forward_webhook_set;
  }

  async function loadAddresses() {
    const data = await api('/api/addresses');
    state.permanent = data.permanent || [];
    state.locked = data.locked || data.addresses || [];
    renderSidebar();
  }

  function renderAddrCard(a) {
    const fwdActive = a.forward_email_enabled || a.forward_webhook_enabled;
    const noStore = fwdActive && !a.forward_keep_copy;
    const fwdBadges = [];
    if (a.forward_email_enabled) fwdBadges.push('Email');
    if (a.forward_webhook_enabled) fwdBadges.push('Discord');

    const statusLine = noStore
      ? `<span class="badge perm">No-copy → ${esc(fwdBadges.join('+'))}</span>`
      : `<span>${a.unread_count > 0 ? `<span class="badge unread">${a.unread_count} unread</span> ` : ''}<span class="badge">${a.message_count} msg</span>${fwdActive ? ` <span class="badge perm">→ ${esc(fwdBadges.join('+'))}</span>` : ''}</span>`;

    const permTtl = state.me
      ? `${state.me.permanent_unread_ttl_days}d / ${state.me.permanent_read_ttl_hours}h`
      : '7d / 24h';
    const rightMeta = a.last_forward_error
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

  function bindCardEvents(container) {
    container.querySelectorAll('.addr-card').forEach(el => {
      el.addEventListener('click', (e) => {
        if (e.target.closest('.copy-addr-btn')) return;
        openInbox(el.dataset.lp);
      });
    });
    container.querySelectorAll('.copy-addr-btn').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        copyText(btn.dataset.copy);
      });
    });
  }

  function renderSidebar() {
    const maxPerm = state.me ? state.me.permanent_slots_max : 5;
    $('perm-section').hidden = maxPerm < 1;
    $('perm-count').textContent = `${state.permanent.length} / ${maxPerm}`;
    $('open-perm-modal-btn').disabled = state.permanent.length >= maxPerm;

    const permList = $('perm-list');
    if (!state.permanent.length) {
      permList.innerHTML = '<div class="empty" style="padding:14px 8px;font-size:12px">No permanent addresses yet.</div>';
    } else {
      permList.innerHTML = state.permanent.map(renderAddrCard).join('');
      bindCardEvents(permList);
    }

    $('locked-count').textContent = String(state.locked.length);
    const lockedList = $('locked-list');
    if (!state.locked.length) {
      lockedList.innerHTML = '<div class="empty" style="padding:14px 8px;font-size:12px">No temporary locked addresses.</div>';
    } else {
      lockedList.innerHTML = state.locked.map(renderAddrCard).join('');
      bindCardEvents(lockedList);
    }
  }

  function addressHeaderSig(addr, msgCount) {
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
      addr.effective_forward_webhook_masked,
      addr.last_forward_at,
      addr.last_forward_error,
      msgCount > 0,
    ]);
  }

  async function openInbox(rawInput, silent = false, forceHeaderRebuild = false) {
    let lp = rawInput.trim().toLowerCase();
    if (lp.includes('@')) lp = lp.split('@')[0];
    if (!lp) return;

    const seq = ++state.inboxSeq;
    try {
      let data;
      try {
        data = await api(`/api/addresses/${encodeURIComponent(lp)}`);
      } catch (err) {
        if (silent || !passwordMode() || !PW_GATE_ERRORS.has(err.message)) throw err;
        const pw = await askPassword({
          title: 'Unlock address',
          hint: `${lp}@${state.me.domain} is protected by a password. Enter it to open this inbox.`,
          submit: 'Unlock',
        });
        if (pw === null) throw err;
        state.addrPasswords.set(lp, pw);
        data = await api(`/api/addresses/${encodeURIComponent(lp)}`);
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
      } else if (state.selectedMsgId && !state.messages.some(m => m.id === state.selectedMsgId)) {
        state.msgSeq += 1;
        state.selectedMsgId = null;
        state.selectedMsg = null;
        state.renderedMsgId = null;
        state.renderedFrameKey = null;
        selectedVanished = true;
      }

      history.replaceState(null, '', `#${encodeURIComponent(state.currentLocalPart)}`);
      renderSidebar();

      const nextSig = addressHeaderSig(state.currentAddress, state.messages.length);
      if (switched || !$('inbox-header')) {
        renderInboxShell();
      } else {
        if (forceHeaderRebuild || prevSig !== nextSig) {
          renderInboxHeader();
          renderForwardBar();
        }
        const countEl = $('inbox-msg-count');
        if (countEl) {
          countEl.textContent = `${state.messages.length} message${state.messages.length === 1 ? '' : 's'}`;
        }
        renderMessageList();
        if (selectedVanished) renderReader();
      }

      if (switched) connectEvents();
    } catch (err) {
      if (seq !== state.inboxSeq) return;
      if (!silent) toast(err.message, true);
    }
  }

  function renderInboxShell() {
    const main = $('main-pane');
    main.innerHTML = `
      <div class="inbox-header" id="inbox-header"></div>
      <div id="forward-bar-host"></div>
      <div class="split">
        <div class="msg-list" id="msg-list"></div>
        <div class="reader" id="reader-pane"></div>
      </div>
    `;
    renderInboxHeader();
    renderForwardBar();
    renderMessageList();
    renderReader();
  }

  function renderInboxHeader() {
    const header = $('inbox-header');
    const addr = state.currentAddress;
    if (!header || !addr) return;

    const maxPerm = state.me ? state.me.permanent_slots_max : 5;
    const canPromote = addr.locked && !addr.is_permanent && state.permanent.length < maxPerm;

    const fwdActive = addr.forward_email_enabled || addr.forward_webhook_enabled;
    const noStore = fwdActive && !addr.forward_keep_copy;
    const statusBadge = addr.is_permanent
      ? `<span class="badge perm">Permanent · ${noStore ? 'Forward & delete (no copy)' : `${state.me.permanent_unread_ttl_days}d unread / ${state.me.permanent_read_ttl_hours}h read`}</span>`
      : addr.locked
        ? `<span class="badge locked">Locked · ${fmtRemaining(addr.locked_until)} left${noStore ? ' · No copy' : ''}</span>`
        : `<span class="badge">Unlocked catch-all</span>`;

    const actions = addr.is_permanent
      ? `<button type="button" class="danger" id="delete-addr-btn">Release slot</button>`
      : addr.locked
        ? `
          ${canPromote ? `<button type="button" id="promote-btn" title="Move to one of your ${maxPerm} permanent slots">Make permanent</button>` : ''}
          <button type="button" id="extend-btn" title="Refresh lock back to ${state.me.max_lock_days} days from now">Extend to ${state.me.max_lock_days}d</button>
          <button type="button" class="danger" id="delete-addr-btn">Delete address</button>
        `
        : `
          <button type="button" class="primary" id="lock-btn">Lock for ${state.me.lock_days} days</button>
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
        ${actions}
      </div>
    `;

    $('copy-current-btn').addEventListener('click', () => copyText(addr.email));
    $('refresh-btn').addEventListener('click', () => { openInbox(addr.local_part, false, true); loadAddresses(); });

    const lockBtn = $('lock-btn');
    if (lockBtn) {
      lockBtn.addEventListener('click', async () => {
        try {
          let body = null;
          if (passwordMode()) {
            const pw = await askPassword({
              title: 'Lock address',
              hint: `Choose a password to protect ${addr.email}. Anyone with this password can read, extend or delete this mailbox — keep it safe.`,
              label: 'New password',
              submit: 'Lock',
            });
            if (pw === null) return;
            body = JSON.stringify({ password: pw });
          }
          await api(`/api/addresses/${encodeURIComponent(addr.local_part)}/lock`, { method: 'POST', ...(body ? { body } : {}) });
          toast(passwordMode()
            ? `Locked ${addr.email} — protected by your password`
            : `Locked ${addr.email} for ${state.me.lock_days} days`);
          await Promise.all([openInbox(addr.local_part, false, true), loadAddresses()]);
        } catch (err) { toast(err.message, true); }
      });
    }

    const promoteBtn = $('promote-btn');
    if (promoteBtn) {
      promoteBtn.addEventListener('click', async () => {
        try {
          await api(`/api/addresses/${encodeURIComponent(addr.local_part)}/promote`, { method: 'POST' });
          toast(`Promoted ${addr.email} to a permanent slot`);
          await Promise.all([openInbox(addr.local_part, false, true), loadAddresses()]);
        } catch (err) { toast(err.message, true); }
      });
    }

    const extendBtn = $('extend-btn');
    if (extendBtn) {
      extendBtn.addEventListener('click', async () => {
        try {
          const updated = await api(`/api/addresses/${encodeURIComponent(addr.local_part)}/extend`, { method: 'POST' });
          toast(`Extended lock — ${fmtRemaining(updated.locked_until)} left`);
          await Promise.all([openInbox(addr.local_part, false, true), loadAddresses()]);
        } catch (err) { toast(err.message, true); }
      });
    }

    const delBtn = $('delete-addr-btn');
    if (delBtn) {
      delBtn.addEventListener('click', async () => {
        const promptMsg = addr.is_permanent
          ? `Release permanent slot ${addr.email} and delete all stored messages inside it? (It will enter a 90-day cooldown so other users cannot claim it.)`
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
          connectEvents();
          await loadAddresses();
          if (delSeq === state.inboxSeq) {
            $('main-pane').innerHTML = '<div class="empty"><strong>Address deleted.</strong><span>Open or create another address above.</span></div>';
          }
        } catch (err) { toast(err.message, true); }
      });
    }
  }

  function renderForwardBar() {
    const host = $('forward-bar-host');
    const addr = state.currentAddress;
    if (!host || !addr || !addr.owned_by_me) {
      if (host) host.innerHTML = '';
      return;
    }

    const fwdActive = addr.forward_email_enabled || addr.forward_webhook_enabled;
    const noStore = fwdActive && !addr.forward_keep_copy;
    const keepTtlLabel = addr.is_permanent
      ? `${state.me.permanent_unread_ttl_days}d / ${state.me.permanent_read_ttl_hours}h`
      : `${state.me.unread_ttl_hours}h / ${state.me.read_ttl_hours}h`;
    const emailLabel = addr.effective_forward_email
      ? esc(addr.effective_forward_email)
      : '<span style="color:var(--dim)">not set</span>';
    const webhookLabel = addr.effective_forward_webhook_set
      ? 'configured'
      : '<span style="color:var(--dim)">not set</span>';

    const statusBits = [];
    if (addr.last_forward_at && !addr.last_forward_error) {
      statusBits.push(`<span class="badge unread">Last forwarded ${fmtAgo(addr.last_forward_at)}</span>`);
    }
    if (addr.last_forward_error) {
      statusBits.push(`<span class="badge err" title="${esc(addr.last_forward_error)}">Error: ${esc(addr.last_forward_error)}</span>`);
    }
    if (addr.forward_email_enabled && state.me && !state.me.smtp_relay_configured) {
      statusBits.push('<span class="badge warn">SMTP relay unconfigured</span>');
    }

    const directBanner = noStore
      ? `<div class="direct-mode-banner">
           <span>⚡ <strong>Forward &amp; delete (no copy) active:</strong> new emails to <code>${esc(addr.email)}</code> (including <code>+tag</code> aliases) are forwarded immediately and <strong>not stored</strong> on the server. If forwarding fails, mail safely falls back to this inbox.</span>
         </div>`
      : '';

    const copyModeControl = fwdActive
      ? `<select id="fwd-copy-mode" aria-label="Server copy behavior when forwarding" title="Choose whether to keep a copy on the server or delete immediately after forwarding">
           <option value="delete" ${!addr.forward_keep_copy ? 'selected' : ''}>Forward &amp; delete (no copy)</option>
           <option value="keep" ${addr.forward_keep_copy ? 'selected' : ''}>Forward &amp; keep copy (${esc(keepTtlLabel)})</option>
         </select>`
      : '';

    const overridesHtml = state.showOverrides
      ? `<form class="forward-overrides" id="override-form">
           <div class="field-col">
             <label for="ov-email">Per-address email override (optional)</label>
             <div class="field-row">
               <input id="ov-email" type="email" value="${esc(addr.forward_email_override || '')}" placeholder="Uses default: ${esc(state.settings?.default_forward_email || 'none')}">
               ${addr.forward_email_override ? '<button type="button" class="small danger" id="ov-clear-email">Use default</button>' : ''}
             </div>
           </div>
           <div class="field-col">
             <label for="ov-webhook">Per-address Discord webhook override (optional)</label>
             <div class="field-row">
               <input id="ov-webhook" type="url" placeholder="${addr.forward_webhook_override_set ? 'Override saved (leave blank to keep)' : 'Uses default Discord webhook'}">
               ${addr.forward_webhook_override_set ? '<button type="button" class="small danger" id="ov-clear-webhook">Use default</button>' : ''}
             </div>
           </div>
           <div class="field-row" style="grid-column:1/-1;justify-content:flex-end">
             <button type="submit" class="small primary">Save overrides</button>
           </div>
         </form>`
      : '';

    host.innerHTML = `
      <div class="forward-bar">
        <div class="forward-row">
          <div class="forward-toggles">
            <label class="toggle-pill ${addr.forward_email_enabled ? 'on' : ''}">
              <input type="checkbox" id="toggle-fwd-email" ${addr.forward_email_enabled ? 'checked' : ''}>
              <span>Forward → Email (${emailLabel})</span>
            </label>
            <label class="toggle-pill ${addr.forward_webhook_enabled ? 'on' : ''}">
              <input type="checkbox" id="toggle-fwd-webhook" ${addr.forward_webhook_enabled ? 'checked' : ''}>
              <span>Forward → Discord (${webhookLabel})</span>
            </label>
            ${copyModeControl}
            <button type="button" class="small" id="toggle-overrides-btn">${state.showOverrides ? 'Hide overrides' : 'Custom targets'}</button>
          </div>
          <div class="forward-status">${statusBits.join('')}</div>
        </div>
        ${overridesHtml}
      </div>
      ${directBanner}
    `;

    const applyToggle = async (emailOn, webhookOn, extra = {}) => {
      try {
        await api(`/api/addresses/${encodeURIComponent(addr.local_part)}/forwarding`, {
          method: 'PUT',
          body: JSON.stringify({
            forward_email_enabled: emailOn,
            forward_webhook_enabled: webhookOn,
            forward_keep_copy: addr.forward_keep_copy,
            ...extra,
          }),
        });
        await Promise.all([openInbox(addr.local_part, false, true), loadAddresses()]);
      } catch (err) {
        toast(err.message, true);
        renderForwardBar();
      }
    };

    const copyModeSel = $('fwd-copy-mode');
    if (copyModeSel) {
      copyModeSel.addEventListener('change', (e) => {
        const keepCopy = e.target.value === 'keep';
        applyToggle(addr.forward_email_enabled, addr.forward_webhook_enabled, {
          forward_keep_copy: keepCopy,
        });
      });
    }

    $('toggle-fwd-email').addEventListener('change', (e) => {
      if (e.target.checked && !addr.effective_forward_email) {
        e.target.checked = false;
        toast('Configure a forwarding email in Forwarding settings or Custom targets first', true);
        openSettingsModal();
        return;
      }
      applyToggle(e.target.checked, addr.forward_webhook_enabled);
    });

    $('toggle-fwd-webhook').addEventListener('change', (e) => {
      if (e.target.checked && !addr.effective_forward_webhook_set) {
        e.target.checked = false;
        toast('Configure a Discord webhook in Forwarding settings or Custom targets first', true);
        openSettingsModal();
        return;
      }
      applyToggle(addr.forward_email_enabled, e.target.checked);
    });

    $('toggle-overrides-btn').addEventListener('click', () => {
      state.showOverrides = !state.showOverrides;
      renderForwardBar();
    });

    const ovForm = $('override-form');
    if (ovForm) {
      ovForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const em = $('ov-email').value.trim();
        const wh = $('ov-webhook').value.trim();
        const payload = {};
        let nextEmailOn = addr.forward_email_enabled;
        if (em) {
          payload.forward_email_override = em;
        } else if (addr.forward_email_override) {
          payload.clear_email_override = true;
          nextEmailOn = addr.forward_email_enabled && !!(state.settings && state.settings.default_forward_email);
        }
        if (wh) payload.forward_webhook_override = wh;
        await applyToggle(nextEmailOn, addr.forward_webhook_enabled, payload);
        toast('Saved per-address forwarding overrides');
      });
    }
    const ovClearEmail = $('ov-clear-email');
    if (ovClearEmail) {
      ovClearEmail.addEventListener('click', async () => {
        const keepEmailOn = addr.forward_email_enabled && !!(state.settings && state.settings.default_forward_email);
        await applyToggle(keepEmailOn, addr.forward_webhook_enabled, { clear_email_override: true });
        toast('Cleared email override');
      });
    }
    const ovClearWebhook = $('ov-clear-webhook');
    if (ovClearWebhook) {
      ovClearWebhook.addEventListener('click', async () => {
        const keepWhOn = addr.forward_webhook_enabled && !!(state.settings && state.settings.default_forward_webhook_set);
        await applyToggle(addr.forward_email_enabled, keepWhOn, { clear_webhook_override: true });
        toast('Cleared Discord webhook override');
      });
    }
  }

  function renderMessageList() {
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
    el.innerHTML = state.messages.map(m => {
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

    el.querySelectorAll('.msg-item').forEach(item => {
      item.addEventListener('click', () => openMessage(item.dataset.id));
    });
  }

  async function openMessage(msgId) {
    const seq = ++state.msgSeq;
    const startLocalPart = state.currentLocalPart;
    try {
      const detail = await api(`/api/messages/${encodeURIComponent(msgId)}/read`, { method: 'POST' });
      if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
      state.selectedMsgId = detail.id;
      state.selectedMsg = detail;
      state.viewMode = detail.html_srcdoc ? 'html' : 'text';
      state.loadRemoteImages = false;
      state.renderedMsgId = null;
      state.renderedFrameKey = null;

      const idx = state.messages.findIndex(m => m.id === detail.id);
      if (idx !== -1) {
        state.messages[idx].first_read_at = detail.first_read_at;
        state.messages[idx].expires_at = detail.expires_at;
      }
      renderMessageList();
      renderReader();
      loadAddresses();
    } catch (err) {
      if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
      toast(err.message, true);
    }
  }

  async function enableRemoteImages() {
    const m = state.selectedMsg;
    if (!m) return;
    const seq = ++state.msgSeq;
    const startLocalPart = state.currentLocalPart;
    if (!m._remoteSrcdoc) {
      try {
        const res = await api(`/api/messages/${encodeURIComponent(m.id)}/html?remote=1`);
        if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
        m._remoteSrcdoc = res.html_srcdoc;
      } catch (err) {
        if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
        toast(err.message, true);
        return;
      }
    }
    if (seq !== state.msgSeq || state.currentLocalPart !== startLocalPart) return;
    state.loadRemoteImages = true;
    updateReaderControlsAndViews();
  }

  function renderReader() {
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
      ? `<div class="attachments"><span style="font-size:12px;color:var(--dim)">Attachments:</span>${m.attachments.map(a =>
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
      extendMsgBtn.disabled = true;
      try {
        const res = await api(`/api/messages/${encodeURIComponent(m.id)}/extend`, { method: 'POST' });
        m.expires_at = res.expires_at;
        const idx = state.messages.findIndex(item => item.id === m.id);
        if (idx !== -1) state.messages[idx].expires_at = res.expires_at;
        const badge = $('reader-expires-badge');
        if (badge) badge.textContent = `expires in ${fmtRemaining(res.expires_at)}`;
        renderMessageList();
        toast(`Extended message — ${fmtRemaining(res.expires_at)} left`);
      } catch (err) {
        toast(err.message, true);
      } finally {
        extendMsgBtn.disabled = false;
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
        await Promise.all([openInbox(state.currentLocalPart), loadAddresses()]);
      } catch (err) { toast(err.message, true); }
    });

    if (passwordMode() && state.currentLocalPart && state.addrPasswords.has(state.currentLocalPart)) {
      pane.querySelectorAll('a.att-chip[href^="/api/messages/"]').forEach(a => {
        a.addEventListener('click', (e) => {
          e.preventDefault();
          secureDownload(a.getAttribute('href'), a.getAttribute('download') || 'file');
        });
      });
    }

    updateReaderControlsAndViews();
  }

  function updateReaderControlsAndViews() {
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

    const iframe = $('mail-iframe');
    const pre = $('mail-pre');
    if (iframe) {
      iframe.hidden = !showHtml;
      iframe.classList.toggle('light', state.mailTheme === 'light');
      const frameKey = `${m.id}:${state.mailTheme}:${state.loadRemoteImages ? '1' : '0'}`;
      if (state.renderedFrameKey !== frameKey) {
        const rawDoc = (state.loadRemoteImages && m._remoteSrcdoc) ? m._remoteSrcdoc : m.html_srcdoc;
        iframe.srcdoc = state.mailTheme === 'light'
          ? rawDoc.replace('class="theme-dark"', 'class="theme-light"')
          : rawDoc;
        state.renderedFrameKey = frameKey;
      }
    }
    if (pre) pre.hidden = showHtml;
  }

  // ---- Modals & Top Controls ----

  function openSettingsModal() {
    loadSettings().then(() => $('settings-modal').showModal()).catch(err => toast(err.message, true));
  }

  $('open-settings-btn').addEventListener('click', openSettingsModal);
  $('close-settings-btn').addEventListener('click', () => $('settings-modal').close());
  $('cancel-settings-btn').addEventListener('click', () => $('settings-modal').close());

  $('settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const emailVal = $('set-email').value.trim();
    const webhookVal = $('set-webhook').value.trim();
    const payload = {};
    if (emailVal) payload.default_forward_email = emailVal;
    if (webhookVal) payload.default_forward_webhook = webhookVal;
    try {
      state.settings = await api('/api/settings', { method: 'PUT', body: JSON.stringify(payload) });
      syncSettingsModal();
      toast('Forwarding settings saved');
      await loadAddresses();
      if (state.currentLocalPart) await openInbox(state.currentLocalPart, true, true);
    } catch (err) { toast(err.message, true); }
  });

  $('clear-email-btn').addEventListener('click', async () => {
    try {
      state.settings = await api('/api/settings', { method: 'PUT', body: JSON.stringify({ clear_email: true }) });
      syncSettingsModal();
      toast('Default forwarding email cleared');
      await loadAddresses();
      if (state.currentLocalPart) await openInbox(state.currentLocalPart, true, true);
    } catch (err) { toast(err.message, true); }
  });

  $('clear-webhook-btn').addEventListener('click', async () => {
    try {
      state.settings = await api('/api/settings', { method: 'PUT', body: JSON.stringify({ clear_webhook: true }) });
      syncSettingsModal();
      toast('Default Discord webhook cleared');
      await loadAddresses();
      if (state.currentLocalPart) await openInbox(state.currentLocalPart, true, true);
    } catch (err) { toast(err.message, true); }
  });

  $('test-webhook-btn').addEventListener('click', async () => {
    const btn = $('test-webhook-btn');
    btn.disabled = true;
    try {
      const res = await api('/api/settings/test', { method: 'POST', body: JSON.stringify({ target: 'webhook' }) });
      toast(res.message);
    } catch (err) { toast(err.message, true); }
    finally { syncSettingsModal(); }
  });

  $('test-email-btn').addEventListener('click', async () => {
    const btn = $('test-email-btn');
    btn.disabled = true;
    try {
      const res = await api('/api/settings/test', { method: 'POST', body: JSON.stringify({ target: 'email' }) });
      toast(res.message);
      await loadSettings();
    } catch (err) { toast(err.message, true); }
    finally { syncSettingsModal(); }
  });

  $('open-perm-modal-btn').addEventListener('click', () => {
    $('perm-custom').value = '';
    $('perm-modal').showModal();
  });
  $('close-perm-btn').addEventListener('click', () => $('perm-modal').close());
  $('cancel-perm-btn').addEventListener('click', () => $('perm-modal').close());

  $('perm-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('create-perm-btn');
    btn.disabled = true;
    try {
      const local_part = $('perm-custom').value.trim();
      const format = $('perm-format').value;
      const addr = await api('/api/permanent', {
        method: 'POST',
        body: JSON.stringify({ local_part: local_part || null, format }),
      });
      $('perm-modal').close();
      await copyText(addr.email);
      await loadAddresses();
      await openInbox(addr.local_part);
    } catch (err) { toast(err.message, true); }
    finally { btn.disabled = false; }
  });

  $('lookup-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const val = $('lookup-input').value.trim();
    if (val) openInbox(val);
  });

  $('gen-btn').addEventListener('click', async () => {
    const btn = $('gen-btn');
    btn.disabled = true;
    try {
      const format = $('gen-format').value;
      const lock = $('gen-lock').checked;
      const payload = { format, lock };
      let chosenPw = null;
      if (lock && passwordMode()) {
        chosenPw = await askPassword({
          title: 'Lock generated address',
          hint: `Choose a password to protect the new address. Only people with this password can read its mail.`,
          label: 'New password',
          submit: 'Generate',
        });
        if (chosenPw === null) return;
        payload.password = chosenPw;
      }
      const addr = await api('/api/addresses/generate', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (chosenPw) state.addrPasswords.set(addr.local_part, chosenPw);
      await copyText(addr.email);
      await loadAddresses();
      await openInbox(addr.local_part);
    } catch (err) {
      toast(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  // ---- Live SSE ----

  function clearSseRefresh() {
    if (state.sseRefreshTimer) {
      clearTimeout(state.sseRefreshTimer);
      state.sseRefreshTimer = null;
    }
    state.pendingRefreshInbox = false;
    state.pendingForceHeader = false;
  }

  function scheduleSseRefresh(refreshInbox = false, forceHeader = false) {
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

  function closeEvents() {
    clearSseRefresh();
    if (state.es) {
      state.es.close();
      state.es = null;
      state.esAddress = undefined;
    }
  }

  function connectEvents() {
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

    es.addEventListener('mail', (e) => {
      let lp = '';
      try { lp = JSON.parse(e.data).local_part || ''; } catch {}
      const refreshInbox = !!(state.currentLocalPart && (!lp || lp === state.currentLocalPart));
      scheduleSseRefresh(refreshInbox, false);
    });

    es.addEventListener('forwarded', (e) => {
      let lp = '';
      try { lp = JSON.parse(e.data).local_part || ''; } catch {}
      const refreshInbox = !!(state.currentLocalPart && lp === state.currentLocalPart);
      scheduleSseRefresh(refreshInbox, refreshInbox);
      if (lp) toast(`Forwarded incoming mail for ${lp}@${state.me.domain}`);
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

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      closeEvents();
    } else {
      loadAddresses().catch(() => {});
      if (state.currentLocalPart) openInbox(state.currentLocalPart, true);
      connectEvents();
    }
  });

  async function init() {
    try {
      await loadMe();
      await Promise.all([loadSettings(), loadAddresses()]);
      const hash = decodeURIComponent(location.hash.replace(/^#/, ''));
      if (hash) {
        await openInbox(hash);
      } else if (state.permanent.length) {
        await openInbox(state.permanent[0].local_part);
      } else if (state.locked.length) {
        await openInbox(state.locked[0].local_part);
      }
      connectEvents();
      setInterval(() => {
        if (document.hidden) return;
        renderSidebar();
        if (state.currentAddress) renderMessageList();
      }, 30000);
    } catch (err) {
      toast(err.message, true);
    }
  }

  init();
})();
