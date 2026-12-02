import { state } from './state';
import { $ } from './dom';
import { toast } from './toast';
import { api } from './api';
import { openInbox } from './inbox';
import { loadAddresses } from './sidebar';
import type { ResendVerificationResponse, SettingsPatch, TestForwardingResponse, UserSettings } from './types';

function anyForwardingEnabled(): boolean {
  return !!(state.me && (state.me.email_forwarding_enabled || state.me.discord_forwarding_enabled));
}

export async function loadSettings(): Promise<void> {
  if (!anyForwardingEnabled()) {
    state.settings = null;
    return;
  }
  state.settings = await api<UserSettings>('/api/settings');
  syncSettingsModal();
}

export function syncSettingsModal(): void {
  const s = state.settings;
  const me = state.me;
  if (!s || !me) return;

  const emailEnabled = !!me.email_forwarding_enabled;
  const discordEnabled = !!me.discord_forwarding_enabled;

  $('settings-email-section').hidden = !emailEnabled;
  $('settings-webhook-section').hidden = !discordEnabled;

  if (emailEnabled) {
    ($('set-email') as HTMLInputElement).value = s.default_forward_email || '';
    const statusEl = $('saved-email-status');
    if (!s.default_forward_email) {
      statusEl.textContent = 'No default forwarding email configured.';
    } else if (s.default_forward_email_verified) {
      statusEl.innerHTML = '<span class="badge unread">Confirmed</span> Ready to receive forwarded emails.';
    } else {
      statusEl.innerHTML = '<span class="badge warn">Pending confirmation</span> Check the recipient inbox for the confirmation link before enabling email forwarding.';
    }

    const relayWarn = $('relay-warning');
    relayWarn.hidden = !!s.smtp_relay_configured;
    if (!s.smtp_relay_configured) {
      relayWarn.innerHTML = discordEnabled
        ? 'Outbound SMTP relay is not configured on the server yet (Discord webhooks work immediately; configure the <code>SMTP_RELAY_*</code> environment variables to enable email delivery).'
        : 'Outbound SMTP relay is not configured on the server yet (configure the <code>SMTP_RELAY_*</code> environment variables to enable email delivery).';
    }

    const fromLabel = s.relay_from || `forward@${me.domain}`;
    $('relay-quota-hint').textContent = s.smtp_relay_configured
      ? `Sender: ${fromLabel} · Daily relay usage: ${s.daily_relay_used} / ${s.daily_relay_limit}`
      : `Sender: ${fromLabel} · Email relay activates once SMTP_RELAY_HOST is configured.`;

    const resendBtn = $('resend-email-btn') as HTMLButtonElement;
    resendBtn.hidden = !s.default_forward_email || s.default_forward_email_verified;
    resendBtn.disabled = !s.default_forward_email || s.default_forward_email_verified || !s.smtp_relay_configured;

    ($('clear-email-btn') as HTMLButtonElement).disabled = !s.default_forward_email;
    ($('test-email-btn') as HTMLButtonElement).disabled =
      !s.default_forward_email || !s.default_forward_email_verified || !s.smtp_relay_configured;
  }

  if (discordEnabled) {
    ($('set-webhook') as HTMLInputElement).value = '';
    $('saved-webhook-status').textContent = s.default_forward_webhook_set
      ? `Saved: ${s.default_forward_webhook_masked}`
      : 'No default Discord webhook configured.';
    ($('clear-webhook-btn') as HTMLButtonElement).disabled = !s.default_forward_webhook_set;
    ($('test-webhook-btn') as HTMLButtonElement).disabled = !s.default_forward_webhook_set;
  }
}

export function openSettingsModal(): void {
  if (!anyForwardingEnabled()) return;
  loadSettings().then(() => ($('settings-modal') as HTMLDialogElement).showModal()).catch((err: Error) => toast(err.message, true));
}

export function initSettingsModal(): void {
  $('open-settings-btn').addEventListener('click', openSettingsModal);
  $('close-settings-btn').addEventListener('click', () => ($('settings-modal') as HTMLDialogElement).close());
  $('cancel-settings-btn').addEventListener('click', () => ($('settings-modal') as HTMLDialogElement).close());

  $('settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const me = state.me;
    if (!me || !anyForwardingEnabled()) return;
    const prevEmail = state.settings?.default_forward_email || '';
    const emailVal = me.email_forwarding_enabled ? ($('set-email') as HTMLInputElement).value.trim() : '';
    const webhookVal = me.discord_forwarding_enabled ? ($('set-webhook') as HTMLInputElement).value.trim() : '';
    const emailChanged = !!(emailVal && emailVal.toLowerCase() !== prevEmail.toLowerCase());
    const payload: SettingsPatch = {};
    if (emailChanged) payload.default_forward_email = emailVal;
    if (webhookVal) payload.default_forward_webhook = webhookVal;
    if (!payload.default_forward_email && !payload.default_forward_webhook) {
      toast('No changes to save');
      return;
    }
    try {
      state.settings = await api<UserSettings>('/api/settings', { method: 'PUT', body: JSON.stringify(payload) });
      syncSettingsModal();
      if (emailChanged && !state.settings.default_forward_email_verified) {
        toast(state.settings.smtp_relay_configured
          ? `Settings saved — confirmation email sent to ${state.settings.default_forward_email}`
          : 'Settings saved — configure SMTP relay to send confirmation email');
      } else {
        toast('Forwarding settings saved');
      }
      await loadAddresses();
      if (state.currentLocalPart) await openInbox(state.currentLocalPart, true, true);
    } catch (err) { toast((err as Error).message, true); }
  });

  $('resend-email-btn').addEventListener('click', async () => {
    const btn = $('resend-email-btn') as HTMLButtonElement;
    btn.disabled = true;
    try {
      const res = await api<ResendVerificationResponse>('/api/settings/verify-email', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      toast(res.message);
      await loadSettings();
      await loadAddresses();
      if (state.currentLocalPart) await openInbox(state.currentLocalPart, true, true);
    } catch (err) { toast((err as Error).message, true); }
    finally { syncSettingsModal(); }
  });

  $('clear-email-btn').addEventListener('click', async () => {
    try {
      state.settings = await api<UserSettings>('/api/settings', { method: 'PUT', body: JSON.stringify({ clear_email: true }) });
      syncSettingsModal();
      toast('Default forwarding email cleared');
      await loadAddresses();
      if (state.currentLocalPart) await openInbox(state.currentLocalPart, true, true);
    } catch (err) { toast((err as Error).message, true); }
  });

  $('clear-webhook-btn').addEventListener('click', async () => {
    try {
      state.settings = await api<UserSettings>('/api/settings', { method: 'PUT', body: JSON.stringify({ clear_webhook: true }) });
      syncSettingsModal();
      toast('Default Discord webhook cleared');
      await loadAddresses();
      if (state.currentLocalPart) await openInbox(state.currentLocalPart, true, true);
    } catch (err) { toast((err as Error).message, true); }
  });

  $('test-webhook-btn').addEventListener('click', async () => {
    const btn = $('test-webhook-btn') as HTMLButtonElement;
    btn.disabled = true;
    try {
      const res = await api<TestForwardingResponse>('/api/settings/test', { method: 'POST', body: JSON.stringify({ target: 'webhook' }) });
      toast(res.message);
    } catch (err) { toast((err as Error).message, true); }
    finally { syncSettingsModal(); }
  });

  $('test-email-btn').addEventListener('click', async () => {
    const btn = $('test-email-btn') as HTMLButtonElement;
    btn.disabled = true;
    try {
      const res = await api<TestForwardingResponse>('/api/settings/test', { method: 'POST', body: JSON.stringify({ target: 'email' }) });
      toast(res.message);
      await loadSettings();
    } catch (err) { toast((err as Error).message, true); }
    finally { syncSettingsModal(); }
  });
}
