import { state } from './state';
import { mustEl } from './dom';
import { toast, copyText } from './toast';
import { api, passwordMode } from './api';
import { askPassword } from './password';
import { actions } from './actions';
import type { AddressView, CreatePermanentRequest, GenerateRequest } from './types';

// Wires the static top-bar controls: inbox lookup, random address generation and the
// permanent-slot modal. Called once from main.ts at script start (same timing the
// monolith had: everything registers before init() finishes awaiting).
export function initTopControls(): void {
  mustEl('lookup-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const val = (mustEl('lookup-input') as HTMLInputElement).value.trim();
    if (val) actions.openInbox(val);
  });

  mustEl('gen-btn').addEventListener('click', async () => {
    const btn = mustEl('gen-btn') as HTMLButtonElement;
    btn.disabled = true;
    try {
      const format = (mustEl('gen-format') as HTMLSelectElement).value;
      const lock = (mustEl('gen-lock') as HTMLInputElement).checked;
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
      await actions.loadAddresses();
      await actions.openInbox(addr.local_part);
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      btn.disabled = false;
    }
  });

  mustEl('open-perm-modal-btn').addEventListener('click', () => {
    (mustEl('perm-custom') as HTMLInputElement).value = '';
    (mustEl('perm-modal') as HTMLDialogElement).showModal();
  });
  mustEl('close-perm-btn').addEventListener('click', () => (mustEl('perm-modal') as HTMLDialogElement).close());
  mustEl('cancel-perm-btn').addEventListener('click', () => (mustEl('perm-modal') as HTMLDialogElement).close());

  mustEl('perm-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = mustEl('create-perm-btn') as HTMLButtonElement;
    btn.disabled = true;
    try {
      const local_part = (mustEl('perm-custom') as HTMLInputElement).value.trim();
      const format = (mustEl('perm-format') as HTMLSelectElement).value;
      const payload: CreatePermanentRequest = { local_part: local_part || null, format };
      const addr = await api<AddressView>('/api/permanent', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      (mustEl('perm-modal') as HTMLDialogElement).close();
      await copyText(addr.email);
      await actions.loadAddresses();
      await actions.openInbox(addr.local_part);
    } catch (err) { toast((err as Error).message, true); }
    finally { btn.disabled = false; }
  });
}
