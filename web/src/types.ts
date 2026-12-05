// API DTOs mirrored from the Rust server (src/store.rs, src/http.rs, src/mime.rs).
// Option<T> in serde serializes to T | null in JSON.

export interface Me {
  id: string;
  name: string;
  domain: string;
  auth_mode: string;
  unread_ttl_hours: number;
  read_ttl_hours: number;
  permanent_unread_ttl_days: number;
  permanent_read_ttl_hours: number;
  permanent_slots_max: number;
  lock_days: number;
  max_lock_days: number;
  email_forwarding_enabled: boolean;
  discord_forwarding_enabled: boolean;
  smtp_relay_configured: boolean;
  /** Second-precision overrides (newer servers); fall back to the hour/day fields above. */
  unread_ttl_secs?: number;
  read_ttl_secs?: number;
  permanent_unread_ttl_secs?: number;
  permanent_read_ttl_secs?: number;
  lock_duration_secs?: number;
  max_lock_horizon_secs?: number;
  tombstone_ttl_secs?: number;
}

export interface UserSettings {
  default_forward_email: string | null;
  default_forward_email_verified: boolean;
  default_forward_webhook_set: boolean;
  default_forward_webhook_masked: string | null;
  smtp_relay_configured: boolean;
  relay_from: string;
  daily_relay_used: number;
  daily_relay_limit: number;
}

export interface AddressView {
  local_part: string;
  email: string;
  is_permanent: boolean;
  locked: boolean;
  owned_by_me: boolean;
  owner_name: string | null;
  created_at: number;
  locked_until: number | null;
  extensions: number;
  message_count: number;
  unread_count: number;
  forward_email_enabled: boolean;
  forward_webhook_enabled: boolean;
  forward_keep_copy: boolean;
  forward_email_override: string | null;
  forward_webhook_override_set: boolean;
  forward_webhook_override_masked: string | null;
  effective_forward_email: string | null;
  effective_forward_email_verified: boolean;
  effective_forward_webhook_set: boolean;
  effective_forward_webhook_masked: string | null;
  last_forward_at: number | null;
  last_forward_error: string | null;
}

export interface AddressesResponse {
  permanent: AddressView[];
  /** Compatibility alias for the same array as `locked`. */
  locked: AddressView[];
  addresses?: AddressView[];
}

export interface InboxResponse {
  address: AddressView;
  messages: MessageSummary[];
}

export interface MessageSummary {
  id: string;
  local_part: string;
  envelope_from: string;
  header_from: string;
  header_to: string;
  subject: string;
  snippet: string;
  size_bytes: number;
  has_attachments: boolean;
  received_at: number;
  first_read_at: number | null;
  expires_at: number;
  unread_ttl_secs: number;
}

export interface AttachmentMeta {
  index: number;
  filename: string;
  content_type: string;
  size: number;
}

export interface MessageDetail {
  id: string;
  local_part: string;
  email: string;
  envelope_from: string;
  envelope_to: string;
  header_from: string;
  header_to: string;
  subject: string;
  size_bytes: number;
  received_at: number;
  first_read_at: number | null;
  expires_at: number;
  unread_ttl_secs: number;
  text_body: string | null;
  html_srcdoc: string | null;
  blocked_remote_images: boolean;
  blocked_remote_image_count: number;
  attachments: AttachmentMeta[];
  /** Client-side cache of the remote-images variant of html_srcdoc. */
  _remoteSrcdoc?: string;
}

export interface ExtendMessageResponse {
  id: string;
  expires_at: number;
}

export interface HtmlResponse {
  html_srcdoc: string;
}

// extend_lock returns the full AddressView; only locked_until is consumed.
export type ExtendAddressResponse = Pick<AddressView, 'locked_until'>;

export interface TestForwardingResponse {
  message: string;
}

export interface ResendVerificationResponse {
  ok: boolean;
  already_verified: boolean;
  message: string;
}

export interface ForwardingPatch {
  forward_email_enabled?: boolean;
  forward_webhook_enabled?: boolean;
  forward_keep_copy?: boolean;
  forward_email_override?: string;
  clear_email_override?: boolean;
  forward_webhook_override?: string;
  clear_webhook_override?: boolean;
}

export interface SettingsPatch {
  default_forward_email?: string;
  default_forward_webhook?: string;
  clear_email?: boolean;
  clear_webhook?: boolean;
}

export interface GenerateRequest {
  format: string;
  lock: boolean;
  password?: string;
}

export interface CreatePermanentRequest {
  local_part: string | null;
  format: string;
}

export interface SsePayload {
  local_part?: string;
}
