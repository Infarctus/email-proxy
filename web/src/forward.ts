import { state } from './state';
import { $, esc } from './dom';
import { fmtAgo } from './format';
import { toast } from './toast';
import { api } from './api';
import { openInbox } from './inbox';
import { loadAddresses } from './sidebar';
import { openSettingsModal } from './settings';
import type { AddressView, ForwardingPatch, ResendVerificationResponse } from './types';

export function renderForwardBar(): void {
  const host = $('forward-bar-host');
  const addr = state.currentAddress;
  const me = state.me;
  const emailFeature = !!(me && me.email_forwarding_enabled);
  const discordFeature = !!(me && me.discord_forwarding_enabled);
  if (!host || !addr || !addr.owned_by_me || (!emailFeature && !discordFeature)) {
    if (host) host.innerHTML = '';
    return;
  }

  const emailEnabled = emailFeature && addr.forward_email_enabled;
  const discordEnabled = discordFeature && addr.forward_webhook_enabled;
  const fwdActive = emailEnabled || discordEnabled;
  const noStore = fwdActive && !addr.forward_keep_copy;
  const keepTtlLabel = addr.is_permanent
    ? `${me!.permanent_unread_ttl_days}d / ${me!.permanent_read_ttl_hours}h`
    : `${me!.unread_ttl_hours}h / ${me!.read_ttl_hours}h`;

  const emailPending = emailFeature && !!addr.effective_forward_email && !addr.effective_forward_email_verified;
  const emailLabel = addr.effective_forward_email
    ? `${esc(addr.effective_forward_email)}${emailPending ? ' · <span style="color:var(--amber)">unconfirmed</span>' : ''}`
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
  if (emailFeature && emailEnabled && !me!.smtp_relay_configured) {
    statusBits.push('<span class="badge warn">SMTP relay unconfigured</span>');
  }
  if (emailPending) {
    statusBits.push(
      `<button type="button" class="small" id="resend-addr-email-btn" ${!me!.smtp_relay_configured ? 'disabled' : ''}>Resend confirmation</button>`,
    );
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

  const emailToggleHtml = emailFeature
    ? `<label class="toggle-pill ${emailEnabled ? 'on' : ''}">
         <input type="checkbox" id="toggle-fwd-email" ${emailEnabled ? 'checked' : ''}>
         <span>Forward → Email (${emailLabel})</span>
       </label>`
    : '';

  const webhookToggleHtml = discordFeature
    ? `<label class="toggle-pill ${discordEnabled ? 'on' : ''}">
         <input type="checkbox" id="toggle-fwd-webhook" ${discordEnabled ? 'checked' : ''}>
         <span>Forward → Discord (${webhookLabel})</span>
       </label>`
    : '';

  const emailOverrideHtml = emailFeature
    ? `<div class="field-col">
         <label for="ov-email">Per-address email override (optional)</label>
         <div class="field-row">
           <input id="ov-email" type="email" value="${esc(addr.forward_email_override || '')}" placeholder="Uses default: ${esc(state.settings?.default_forward_email || 'none')}">
           ${addr.forward_email_override ? '<button type="button" class="small danger" id="ov-clear-email">Use default</button>' : ''}
         </div>
       </div>`
    : '';

  const webhookOverrideHtml = discordFeature
    ? `<div class="field-col">
         <label for="ov-webhook">Per-address Discord webhook override (optional)</label>
         <div class="field-row">
           <input id="ov-webhook" type="url" placeholder="${addr.forward_webhook_override_set ? 'Override saved (leave blank to keep)' : 'Uses default Discord webhook'}">
           ${addr.forward_webhook_override_set ? '<button type="button" class="small danger" id="ov-clear-webhook">Use default</button>' : ''}
         </div>
       </div>`
    : '';

  const overridesHtml = state.showOverrides
    ? `<form class="forward-overrides" id="override-form">
           ${emailOverrideHtml}
           ${webhookOverrideHtml}
           <div class="field-row" style="grid-column:1/-1;justify-content:flex-end">
             <button type="submit" class="small primary">Save overrides</button>
           </div>
         </form>`
    : '';

  host.innerHTML = `
      <div class="forward-bar">
        <div class="forward-row">
          <div class="forward-toggles">
            ${emailToggleHtml}
            ${webhookToggleHtml}
            ${copyModeControl}
            <button type="button" class="small" id="toggle-overrides-btn">${state.showOverrides ? 'Hide overrides' : 'Custom targets'}</button>
          </div>
          <div class="forward-status">${statusBits.join('')}</div>
        </div>
        ${overridesHtml}
      </div>
      ${directBanner}
    `;

  const applyToggle = async (
    emailOn: boolean,
    webhookOn: boolean,
    extra: Partial<ForwardingPatch> = {},
  ): Promise<AddressView | null> => {
    const body: ForwardingPatch = {
      forward_keep_copy: addr.forward_keep_copy,
      ...extra,
    };
    if (emailFeature) body.forward_email_enabled = emailOn;
    if (discordFeature) body.forward_webhook_enabled = webhookOn;
    try {
      const updated = await api<AddressView>(`/api/addresses/${encodeURIComponent(addr.local_part)}/forwarding`, {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      await Promise.all([openInbox(addr.local_part, false, true), loadAddresses()]);
      return updated;
    } catch (err) {
      toast((err as Error).message, true);
      renderForwardBar();
      return null;
    }
  };

  const copyModeSel = $('fwd-copy-mode');
  if (copyModeSel) {
    copyModeSel.addEventListener('change', (e) => {
      const keepCopy = (e.target as HTMLSelectElement).value === 'keep';
      applyToggle(emailEnabled, discordEnabled, {
        forward_keep_copy: keepCopy,
      });
    });
  }

  const toggleEmail = $('toggle-fwd-email') as HTMLInputElement | null;
  if (toggleEmail) {
    toggleEmail.addEventListener('change', (e) => {
      const checked = (e.target as HTMLInputElement).checked;
      if (checked && !addr.effective_forward_email) {
        (e.target as HTMLInputElement).checked = false;
        toast('Configure a forwarding email in Forwarding settings or Custom targets first', true);
        openSettingsModal();
        return;
      }
      if (checked && !addr.effective_forward_email_verified) {
        (e.target as HTMLInputElement).checked = false;
        toast('Confirm this forwarding email address first via the link sent to that inbox', true);
        return;
      }
      applyToggle(checked, discordEnabled);
    });
  }

  const toggleWebhook = $('toggle-fwd-webhook') as HTMLInputElement | null;
  if (toggleWebhook) {
    toggleWebhook.addEventListener('change', (e) => {
      const checked = (e.target as HTMLInputElement).checked;
      if (checked && !addr.effective_forward_webhook_set) {
        (e.target as HTMLInputElement).checked = false;
        toast('Configure a Discord webhook in Forwarding settings or Custom targets first', true);
        openSettingsModal();
        return;
      }
      applyToggle(emailEnabled, checked);
    });
  }

  const resendAddrBtn = $('resend-addr-email-btn') as HTMLButtonElement | null;
  if (resendAddrBtn && addr.effective_forward_email) {
    const targetEmail = addr.effective_forward_email;
    resendAddrBtn.addEventListener('click', async () => {
      resendAddrBtn.disabled = true;
      try {
        const res = await api<ResendVerificationResponse>('/api/settings/verify-email', {
          method: 'POST',
          body: JSON.stringify({ email: targetEmail }),
        });
        toast(res.message);
        await Promise.all([openInbox(addr.local_part, false, true), loadAddresses()]);
      } catch (err) {
        toast((err as Error).message, true);
        resendAddrBtn.disabled = !me!.smtp_relay_configured;
      }
    });
  }

  $('toggle-overrides-btn').addEventListener('click', () => {
    state.showOverrides = !state.showOverrides;
    renderForwardBar();
  });

  const ovForm = $('override-form');
  if (ovForm) {
    ovForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const emInput = $('ov-email') as HTMLInputElement | null;
      const whInput = $('ov-webhook') as HTMLInputElement | null;
      const em = emInput ? emInput.value.trim() : '';
      const wh = whInput ? whInput.value.trim() : '';
      const prevOv = addr.forward_email_override || '';
      const emailChanged = !!(emailFeature && em && em.toLowerCase() !== prevOv.toLowerCase());
      const payload: Partial<ForwardingPatch> = {};
      let nextEmailOn = emailEnabled;
      if (emailFeature) {
        if (emailChanged) {
          payload.forward_email_override = em;
        } else if (!em && addr.forward_email_override) {
          payload.clear_email_override = true;
          nextEmailOn = emailEnabled && !!(state.settings?.default_forward_email && state.settings.default_forward_email_verified);
        }
      }
      if (discordFeature && wh) {
        payload.forward_webhook_override = wh;
      }
      const updated = await applyToggle(nextEmailOn, discordEnabled, payload);
      if (updated) {
        if (emailChanged && !updated.effective_forward_email_verified) {
          toast(me!.smtp_relay_configured
            ? `Override saved — confirmation email sent to ${updated.effective_forward_email}`
            : 'Override saved — configure SMTP relay to send confirmation email');
        } else {
          toast('Saved per-address forwarding overrides');
        }
      }
    });
  }
  const ovClearEmail = $('ov-clear-email');
  if (ovClearEmail) {
    ovClearEmail.addEventListener('click', async () => {
      const keepEmailOn = emailEnabled && !!(state.settings?.default_forward_email && state.settings.default_forward_email_verified);
      const updated = await applyToggle(keepEmailOn, discordEnabled, { clear_email_override: true });
      if (updated) toast('Cleared email override');
    });
  }
  const ovClearWebhook = $('ov-clear-webhook');
  if (ovClearWebhook) {
    ovClearWebhook.addEventListener('click', async () => {
      const keepWhOn = discordEnabled && !!(state.settings && state.settings.default_forward_webhook_set);
      const updated = await applyToggle(emailEnabled, keepWhOn, { clear_webhook_override: true });
      if (updated) toast('Cleared Discord webhook override');
    });
  }
}
