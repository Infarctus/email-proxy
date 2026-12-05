// Leaf module: no imports.

/** Safe lookup: returns null when the element is absent (dynamic UI regions). */
export function el(id: string): HTMLElement | null {
  return document.getElementById(id);
}

/**
 * Strict lookup for elements that are guaranteed by the static shell
 * (`src/index.html`, defer-loaded). Throws a descriptive error instead of the
 * old null-dereference if an ID ever disappears.
 */
export function mustEl(id: string): HTMLElement {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing required element #${id}`);
  return node;
}

export function esc(s: unknown): string {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' } as Record<string, string>)[c]);
}
