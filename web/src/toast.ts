import { mustEl } from './dom';

// Replaces the monolith's `toast._t` function property with a module-scoped timer.
let toastTimer: number | undefined;

export function toast(msg: string, isErr = false): void {
  const el = mustEl('toast');
  el.textContent = msg;
  el.classList.toggle('err', isErr);
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3200);
}

export async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    toast(`Copied ${text}`);
  } catch {
    toast('Copy failed — select manually', true);
  }
}
