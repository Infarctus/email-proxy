// Leaf module: no imports.

export function $(id: string): HTMLElement {
  // The original monolith called document.getElementById(...) directly and relied on the
  // element existing (all IDs come from static/index.html, and the script is defer-loaded).
  // The cast keeps that exact runtime behavior (a null dereference if an ID ever disappears).
  return document.getElementById(id) as HTMLElement;
}

export function esc(s: unknown): string {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' } as Record<string, string>)[c]);
}
