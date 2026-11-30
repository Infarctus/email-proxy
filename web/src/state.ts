import type { AddressView, Me, MessageDetail, MessageSummary, UserSettings } from './types';

export interface AppState {
  me: Me | null;
  settings: UserSettings | null;
  permanent: AddressView[];
  locked: AddressView[];
  currentLocalPart: string | null;
  currentAddress: AddressView | null;
  messages: MessageSummary[];
  selectedMsgId: string | null;
  selectedMsg: MessageDetail | null;
  viewMode: 'html' | 'text';
  mailTheme: 'dark' | 'light';
  loadRemoteImages: boolean;
  renderedMsgId: string | null;
  renderedFrameKey: string | null;
  showOverrides: boolean;
  es: EventSource | null;
  esAddress: string | undefined;
  esConnectedOnce: boolean;
  esErrors: number;
  inboxSeq: number;
  msgSeq: number;
  sseRefreshTimer: number | null;
  pendingRefreshInbox: boolean;
  pendingForceHeader: boolean;
  addrPasswords: Map<string, string>;
}

// Leaf module: imports nothing at runtime, so a `const` export is safe here.
// See web/README.md for the cycle rule that forbids const exports elsewhere.
export const state: AppState = {
  me: null,
  settings: null,
  permanent: [],
  locked: [],
  currentLocalPart: null,
  currentAddress: null,
  messages: [],
  selectedMsgId: null,
  selectedMsg: null,
  viewMode: 'html',
  mailTheme: 'dark',
  loadRemoteImages: false,
  renderedMsgId: null,
  renderedFrameKey: null,
  showOverrides: false,
  es: null,
  esAddress: undefined,
  esConnectedOnce: false,
  esErrors: 0,
  inboxSeq: 0,
  msgSeq: 0,
  sseRefreshTimer: null,
  pendingRefreshInbox: false,
  pendingForceHeader: false,
  addrPasswords: new Map(),
};
