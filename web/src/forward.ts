import { state } from './state';
import { $, esc } from './dom';
import { fmtAgo } from './format';
import { toast } from './toast';
import { api } from './api';
import { openInbox } from './inbox';
import { loadAddresses } from './sidebar';
import { openSettingsModal } from './settings';
import type { ForwardingPatch } from './types';

export function renderForwardBar(): void {
  const host = $('forward-bar-host');
  const addr = state.currentAddress;
  if (!host || !addr || !addr.owned_by_me) {
    if (host) host.innerHTML = '';
    return;
  }

  const fwdActive = addr.forward_email_enabled || addr.forward_webhook_enabled;
  const noStore = fwdActive && !addr.forward_keep_copy;
  const keepTtlLabel = addr.is_permanent
    ? `${state.me!.permanent_unread_ttl_days}d / ${state.me!.permanent_read_ttl_hours}h`
    : `${state.me!.unread_ttl_hours}h / ${state.me!.read_ttl_hours}h`;
  const emailLabel = addr.effective_forward_email
    ? esc(addr.effective_forward_email)
    : '<span style="color:var(--dim)">not set</span>';
  const webhookLabel = addr.effective_forward_webhook_set
    ? 'configured'
    : '<span style="color:var(--dim)">not set</span>';

  const statusBits: string[] = [];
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

  const applyToggle = async (emailOn: boolean, webhookOn: boolean, extra: Partial<ForwardingPatch> = {}): Promise<void> => {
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
      toast((err as Error).message, true);
      renderForwardBar();
    }
  };

  const copyModeSel = $('fwd-copy-mode');
  if (copyModeSel) {
    copyModeSel.addEventListener('change', (e) => {
      const keepCopy = (e.target as HTMLSelectElement).value === 'keep';
      applyToggle(addr.forward_email_enabled, addr.forward_webhook_enabled, {
        forward_keep_copy: keepCopy,
      });
    });
  }

  ($('toggle-fwd-email') as HTMLInputElement).addEventListener('change', (e) => {
    if ((e.target as HTMLInputElement).checked && !addr.effective_forward_email) {
      (e.target as HTMLInputElement).checked = false;
      toast('Configure a forwarding email in Forwarding settings or Custom targets first', true);
      openSettingsModal();
      return;
    }
    applyToggle((e.target as HTMLInputElement).checked, addr.forward_webhook_enabled);
  });

  ($('toggle-fwd-webhook') as HTMLInputElement).addEventListener('change', (e) => {
    if ((e.target as HTMLInputElement).checked && !addr.effective_forward_webhook_set) {
      (e.target as HTMLInputElement).checked = false;
      toast('Configure a Discord webhook in Forwarding settings or Custom targets first', true);
      openSettingsModal();
      return;
    }
    applyToggle(addr.forward_email_enabled, (e.target as HTMLInputElement).checked);
  });

  $('toggle-overrides-btn').addEventListener('click', () => {
    state.showOverrides = !state.showOverrides;
    renderForwardBar();
  });

  const ovForm = $('override-form');
  if (ovForm) {
    ovForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const em = ($('ov-email') as HTMLInputElement).value.trim();
      const wh = ($('ov-webhook') as HTMLInputElement).value.trim();
      const payload: Partial<ForwardingPatch> = {};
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
