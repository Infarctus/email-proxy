// Typed action registry: the only seam between UI modules.
//
// Historically the dashboard modules called each other directly, which formed an
// 8-module import cycle and forced every cross-module export to be a hoisted
// `function`. Instead, `main.ts` wires the concrete implementations once at
// startup; feature modules import this leaf and call through `actions`, so the
// static import graph stays a DAG.
//
// This module intentionally has no imports (not even type-only), which keeps it a
// leaf and makes the acyclic rule easy to verify.

export interface AppActions {
  openInbox(localPart: string, silent?: boolean, forceHeaderRebuild?: boolean): Promise<void>;
  loadAddresses(): Promise<void>;
  renderSidebar(): void;
  renderMessageList(): void;
  renderReader(): void;
  renderForwardBar(): void;
  connectEvents(): void;
  openSettingsModal(): void;
}

/** Filled in by `main.ts` before any event handler can run. */
export const actions: AppActions = {} as AppActions;

export function wireActions(impl: AppActions): void {
  Object.assign(actions, impl);
}
