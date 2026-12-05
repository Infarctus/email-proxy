import { mustEl } from './dom';

export interface PasswordPromptOptions {
  title?: string;
  hint?: string;
  label?: string;
  submit?: string;
  initial?: string;
}

export function askPassword(opts: PasswordPromptOptions): Promise<string | null> {
  return new Promise((resolve) => {
    const dlg = mustEl('pw-modal') as HTMLDialogElement;
    mustEl('pw-title').textContent = opts.title || 'Address password';
    mustEl('pw-hint').textContent = opts.hint || '';
    mustEl('pw-label').textContent = opts.label || 'Password';
    mustEl('submit-pw-btn').textContent = opts.submit || 'Unlock';
    const input = mustEl('pw-input') as HTMLInputElement;
    input.value = opts.initial || '';
    let settled = false;
    const done = (val: string | null) => {
      if (settled) return;
      settled = true;
      cleanup();
      try { dlg.close(); } catch {}
      resolve(val);
    };
    const onSubmit = (e: Event) => { e.preventDefault(); done(input.value); };
    const onCancel = () => done(null);
    function cleanup() {
      mustEl('pw-form').removeEventListener('submit', onSubmit);
      mustEl('cancel-pw-btn').removeEventListener('click', onCancel);
      mustEl('close-pw-btn').removeEventListener('click', onCancel);
      dlg.removeEventListener('close', onCancel);
    }
    mustEl('pw-form').addEventListener('submit', onSubmit);
    mustEl('cancel-pw-btn').addEventListener('click', onCancel);
    mustEl('close-pw-btn').addEventListener('click', onCancel);
    dlg.addEventListener('close', onCancel);
    dlg.showModal();
    input.focus();
  });
}
