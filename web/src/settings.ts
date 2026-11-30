import { state } from './state';
import { $ } from './dom';
import { toast } from './toast';
import { api } from './api';
import { openInbox } from './inbox';
import { loadAddresses } from './sidebar';
import type { SettingsPatch, TestForwardingResponse, UserSettings } from './types';

export async function loadSettings(): Promise<void> {
  state.settings = await api<UserSettings>('/api/settings');
  syncSettingsModal();
}

export function syncSettingsModal(): void {
  const s = state.settings;
  if (!s) return;
  ($('set-email') as HTMLInputElement).value = s.default_forward_email || '';
  ($('set-webhook') as HTMLInputElement).value = '';
  $('saved-webhook-status').textContent = s.default_forward_webhook_set
    ? `Saved: ${s.default_forward_webhook_masked}`
    : 'No default Discord webhook configured.';
  $('relay-warning').hidden = !!s.smtp_relay_configured;
  const fromLabel = s.relay_from || (state.me ? `forward@${state.me.domain}` : 'forward@example.com');
  $('relay-quota-hint').textContent = s.smtp_relay_configured
    ? `Sender: ${fromLabel} · Daily relay usage: ${s.daily_relay_used} / ${s.daily_relay_limit}`
    : `Sender: ${fromLabel} · Email relay activates once SMTP_RELAY_HOST is configured.`;
  ($('clear-email-btn') as HTMLButtonElement).disabled = !s.default_forward_email;
  ($('test-email-btn') as HTMLButtonElement).disabled = !s.default_forward_email || !s.smtp_relay_configured;
  ($('clear-webhook-btn') as HTMLButtonElement).disabled = !s.default_forward_webhook_set;
  ($('test-webhook-btn') as HTMLButtonElement).disabled = !s.default_forward_webhook_set;
}

export function openSettingsModal(): void {
  loadSettings().then(() => ($('settings-modal') as HTMLDialogElement).showModal()).catch((err: Error) => toast(err.message, true));
}

export function initSettingsModal(): void {
  $('open-settings-btn').addEventListener('click', openSettingsModal);
  $('close-settings-btn').addEventListener('click', () => ($('settings-modal') as HTMLDialogElement).close());
  $('cancel-settings-btn').addEventListener('click', () => ($('settings-modal') as HTMLDialogElement).close());

  $('settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const emailVal = ($('set-email') as HTMLInputElement).value.trim();
    const webhookVal = ($('set-webhook') as HTMLInputElement).value.trim();
    const payload: SettingsPatch = {};
    if (emailVal) payload.default_forward_email = emailVal;
    if (webhookVal) payload.default_forward_webhook = webhookVal;
    try {
      state.settings = await api<UserSettings>('/api/settings', { method: 'PUT', body: JSON.stringify(payload) });
      syncSettingsModal();
      toast('Forwarding settings saved');
      await loadAddresses();
      if (state.currentLocalPart) await openInbox(state.currentLocalPart, true, true);
    } catch (err) { toast((err as Error).message, true); }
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
