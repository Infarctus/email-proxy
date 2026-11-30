import { state } from './state';
import { $ } from './dom';
import { toast, copyText } from './toast';
import { api, passwordMode } from './api';
import { askPassword } from './password';
import { openInbox } from './inbox';
import { loadAddresses } from './sidebar';
import type { AddressView, CreatePermanentRequest, GenerateRequest } from './types';

// Wires the static top-bar controls: inbox lookup, random address generation and the
// permanent-slot modal. Called once from main.ts at script start (same timing the
// monolith had: everything registers before init() finishes awaiting).
export function initTopControls(): void {
  $('lookup-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const val = ($('lookup-input') as HTMLInputElement).value.trim();
    if (val) openInbox(val);
  });

  $('gen-btn').addEventListener('click', async () => {
    const btn = $('gen-btn') as HTMLButtonElement;
    btn.disabled = true;
    try {
      const format = ($('gen-format') as HTMLSelectElement).value;
      const lock = ($('gen-lock') as HTMLInputElement).checked;
      const payload: GenerateRequest = { format, lock };
      let chosenPw: string | null = null;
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
      const addr = await api<AddressView>('/api/addresses/generate', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (chosenPw) state.addrPasswords.set(addr.local_part, chosenPw);
      await copyText(addr.email);
      await loadAddresses();
      await openInbox(addr.local_part);
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      btn.disabled = false;
    }
  });

  $('open-perm-modal-btn').addEventListener('click', () => {
    ($('perm-custom') as HTMLInputElement).value = '';
    ($('perm-modal') as HTMLDialogElement).showModal();
  });
  $('close-perm-btn').addEventListener('click', () => ($('perm-modal') as HTMLDialogElement).close());
  $('cancel-perm-btn').addEventListener('click', () => ($('perm-modal') as HTMLDialogElement).close());

  $('perm-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('create-perm-btn') as HTMLButtonElement;
    btn.disabled = true;
    try {
      const local_part = ($('perm-custom') as HTMLInputElement).value.trim();
      const format = ($('perm-format') as HTMLSelectElement).value;
      const payload: CreatePermanentRequest = { local_part: local_part || null, format };
      const addr = await api<AddressView>('/api/permanent', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      ($('perm-modal') as HTMLDialogElement).close();
      await copyText(addr.email);
      await loadAddresses();
      await openInbox(addr.local_part);
    } catch (err) { toast((err as Error).message, true); }
    finally { btn.disabled = false; }
  });
}
