import { $ } from './dom';

export interface PasswordPromptOptions {
  title?: string;
  hint?: string;
  label?: string;
  submit?: string;
  initial?: string;
}

export function askPassword(opts: PasswordPromptOptions): Promise<string | null> {
  return new Promise((resolve) => {
    const dlg = $('pw-modal') as HTMLDialogElement;
    $('pw-title').textContent = opts.title || 'Address password';
    $('pw-hint').textContent = opts.hint || '';
    $('pw-label').textContent = opts.label || 'Password';
    $('submit-pw-btn').textContent = opts.submit || 'Unlock';
    const input = $('pw-input') as HTMLInputElement;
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
