use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine;
use mail_parser::{
    Addr, Address, Encoding, MessageParser, MessagePart, MimeHeaders, parsers::MessageStream,
};
use serde::Serialize;

const MAX_INLINE_CID_BYTES: usize = 2 * 1024 * 1024;
const MAX_INLINE_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const MAX_INLINE_IMAGES: usize = 8;
const MAX_SNIPPET_HTML_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone)]
pub struct ParsedSummary {
    pub header_from: String,
    pub header_to: String,
    pub subject: String,
    pub has_attachments: bool,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttachmentMeta {
    pub index: usize,
    pub filename: String,
    pub content_type: String,
    pub size: usize,
}

#[derive(Debug, Clone)]
pub struct AttachmentData {
    pub filename: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ParsedBody {
    pub header_from: String,
    pub header_to: String,
    pub subject: String,
    pub text_body: Option<String>,
    pub html_srcdoc: Option<String>,
    pub blocked_remote_images: bool,
    pub blocked_remote_image_count: usize,
    pub attachments: Vec<AttachmentMeta>,
}

#[derive(Debug, Clone)]
pub struct ForwardParts {
    pub header_from: String,
    pub reply_to: Option<String>,
    pub subject: String,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
    pub attachments: Vec<AttachmentData>,
}

pub fn has_forwarded_loop_header(raw: &[u8]) -> bool {
    let parser = MessageParser::default();
    let Some(msg) = parser.parse_headers(raw) else {
        return false;
    };
    msg.headers()
        .iter()
        .any(|h| h.name().eq_ignore_ascii_case("x-email-proxy-forwarded"))
}

// mail-parser converts text (including HTML) to UTF-8 before exposing
// contents(). Decode only the transfer encoding for files sent onward.
fn forwarded_file_bytes(raw: &[u8], part: &MessagePart<'_>) -> Vec<u8> {
    if !part.is_text() {
        return part.contents().to_vec();
    }
    let Some(body) = raw.get(part.offset_body as usize..part.offset_end as usize) else {
        return part.contents().to_vec();
    };
    let mut stream = MessageStream::new(body);
    match part.encoding {
        Encoding::None => body.to_vec(),
        Encoding::Base64 => stream.decode_base64_mime(b"").1.into_owned(),
        Encoding::QuotedPrintable => stream.decode_quoted_printable_mime(b"").1.into_owned(),
    }
}

fn forwarded_content_type(part: &MessagePart<'_>) -> String {
    let mut mime = part_mime_type(part);
    // Keep the charset with the original bytes for the email relay and preview.
    if let Some(charset) = part.content_type().and_then(|ct| ct.attribute("charset"))
        && (1..=64).contains(&charset.len())
        && charset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        mime.push_str("; charset=");
        mime.push_str(charset);
    }
    mime
}

/// Extract the parts needed to forward a message. When
/// `include_attachment_bytes` is false, attachment payloads are skipped
/// instead of being copied out of the parsed message. Callers that relay the
/// files by email or upload them to a webhook must pass true.
pub fn extract_forward_parts(
    raw: &[u8],
    fallback_from: &str,
    include_attachment_bytes: bool,
) -> ForwardParts {
    let parser = MessageParser::default();
    let Some(msg) = parser.parse(raw) else {
        return ForwardParts {
            header_from: sanitize_header_text(fallback_from, 120),
            reply_to: None,
            subject: "(unparseable message)".to_string(),
            text_body: Some(String::from_utf8_lossy(raw).into_owned()),
            html_body: None,
            attachments: Vec::new(),
        };
    };

    let header_from = format_address(msg.from())
        .map(|s| sanitize_header_text(&s, 120))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_header_text(fallback_from, 120));

    let reply_to = first_email_address(msg.reply_to())
        .or_else(|| first_email_address(msg.from()))
        .map(|s| sanitize_header_text(&s, 254));

    let subject = msg
        .subject()
        .map(|s| sanitize_header_text(s, 900))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(no subject)".to_string());

    let text_body = msg.body_text(0).map(|s| s.into_owned());
    let html_body = msg.body_html(0).map(|s| s.into_owned());

    let attachments = msg
        .attachments()
        .enumerate()
        .map(|(idx, part)| {
            let filename = part
                .attachment_name()
                .map(sanitize_filename)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("attachment-{}", idx + 1));
            AttachmentData {
                filename,
                content_type: forwarded_content_type(part),
                bytes: if include_attachment_bytes {
                    forwarded_file_bytes(raw, part)
                } else {
                    Vec::new()
                },
            }
        })
        .collect();

    ForwardParts {
        header_from,
        reply_to,
        subject,
        text_body,
        html_body,
        attachments,
    }
}

pub fn plain_preview_from_parts(parts: &ForwardParts, max_chars: usize) -> String {
    if let Some(ref txt) = parts.text_body {
        let trimmed = txt.trim();
        if !trimmed.is_empty() {
            return truncate_chars(trimmed, max_chars);
        }
    }
    if let Some(ref html) = parts.html_body {
        let prefix = truncate_utf8(html, 32 * 1024);
        let stripped = ammonia::Builder::new()
            .tags(Default::default())
            .clean(prefix)
            .to_string();
        return truncate_chars(&collapse_ws(&stripped, max_chars), max_chars);
    }
    "(empty message)".to_string()
}

pub fn sanitize_header_text(input: &str, max_chars: usize) -> String {
    collapse_ws(input, max_chars)
}

fn first_email_address(addr: Option<&Address<'_>>) -> Option<String> {
    let addr = addr?;
    match addr {
        Address::List(items) => items
            .iter()
            .find_map(|a| a.address.as_ref().map(|e| e.trim().to_string())),
        Address::Group(groups) => groups.iter().find_map(|g| {
            g.addresses
                .iter()
                .find_map(|a| a.address.as_ref().map(|e| e.trim().to_string()))
        }),
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push('…');
            break;
        }
        if !is_bidi_or_zw(ch) && (!ch.is_control() || ch == '\n' || ch == '\t') {
            out.push(ch);
        }
    }
    out
}

pub fn parse_summary(raw: &[u8], fallback_from: &str, fallback_to: &str) -> ParsedSummary {
    let parser = MessageParser::default();
    let Some(msg) = parser.parse(raw) else {
        return ParsedSummary {
            header_from: fallback_from.to_string(),
            header_to: fallback_to.to_string(),
            subject: "(unparseable message)".to_string(),
            has_attachments: false,
            snippet: String::new(),
        };
    };

    let header_from = format_address(msg.from()).unwrap_or_else(|| fallback_from.to_string());
    let header_to = format_address(msg.to()).unwrap_or_else(|| fallback_to.to_string());
    let subject = msg
        .subject()
        .map(|s| collapse_ws(s, 240))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(no subject)".to_string());

    let text_preview = msg
        .body_text(0)
        .map(|c| c.into_owned())
        .or_else(|| {
            msg.body_html(0).map(|h| {
                let prefix = truncate_utf8(&h, MAX_SNIPPET_HTML_BYTES);
                ammonia::Builder::new()
                    .tags(Default::default())
                    .clean(prefix)
                    .to_string()
            })
        })
        .unwrap_or_default();

    let snippet = collapse_ws(&text_preview, 180);
    // Avoid decoding any attachment payloads just to answer a boolean
    let has_attachments = msg.attachments().next().is_some();

    ParsedSummary {
        header_from,
        header_to,
        subject,
        has_attachments,
        snippet,
    }
}

pub fn parse_body(raw: &[u8], fallback_from: &str, fallback_to: &str) -> ParsedBody {
    let parser = MessageParser::default();
    let Some(msg) = parser.parse(raw) else {
        return ParsedBody {
            header_from: fallback_from.to_string(),
            header_to: fallback_to.to_string(),
            subject: "(unparseable message)".to_string(),
            text_body: Some(String::from_utf8_lossy(raw).into_owned()),
            html_srcdoc: None,
            blocked_remote_images: false,
            blocked_remote_image_count: 0,
            attachments: Vec::new(),
        };
    };

    let header_from = format_address(msg.from()).unwrap_or_else(|| fallback_from.to_string());
    let header_to = format_address(msg.to()).unwrap_or_else(|| fallback_to.to_string());
    let subject = msg
        .subject()
        .map(|s| collapse_ws(s, 300))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(no subject)".to_string());

    let text_body = msg.body_text(0).map(|s| s.into_owned());
    let cid_map = Arc::new(build_cid_map(&msg));

    let mut blocked_remote_image_count = 0usize;
    let html_srcdoc = msg.body_html(0).map(|html| {
        let (sanitized, blocked_count) = sanitize_html(&html, Arc::clone(&cid_map), false);
        blocked_remote_image_count = blocked_count;
        wrap_srcdoc(&sanitized, false)
    });

    let attachments = collect_attachment_meta(&msg);

    ParsedBody {
        header_from,
        header_to,
        subject,
        text_body,
        html_srcdoc,
        blocked_remote_images: blocked_remote_image_count > 0,
        blocked_remote_image_count,
        attachments,
    }
}

/// Lazily render the sanitized HTML srcdoc with optional remote images enabled.
pub fn parse_html_srcdoc(raw: &[u8], allow_remote_images: bool) -> Option<String> {
    let parser = MessageParser::default();
    let msg = parser.parse(raw)?;
    let html = msg.body_html(0)?;
    let cid_map = Arc::new(build_cid_map(&msg));
    let (sanitized, _) = sanitize_html(&html, cid_map, allow_remote_images);
    Some(wrap_srcdoc(&sanitized, allow_remote_images))
}

pub fn extract_attachment(raw: &[u8], index: usize) -> Option<AttachmentData> {
    let parser = MessageParser::default();
    let msg = parser.parse(raw)?;
    let part = msg.attachments().nth(index)?;
    let filename = part
        .attachment_name()
        .map(sanitize_filename)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("attachment-{}", index + 1));
    let content_type = part_mime_type(part);
    Some(AttachmentData {
        filename,
        content_type,
        bytes: part.contents().to_vec(),
    })
}

fn build_cid_map(msg: &mail_parser::Message<'_>) -> HashMap<String, String> {
    let mut cid_map: HashMap<String, String> = HashMap::new();
    let mut total_raw_bytes = 0usize;
    let mut count = 0usize;

    for part in msg.attachments() {
        if count >= MAX_INLINE_IMAGES {
            break;
        }
        let Some(cid) = part.content_id() else {
            continue;
        };
        let bytes = part.contents();
        if bytes.is_empty()
            || bytes.len() > MAX_INLINE_CID_BYTES
            || total_raw_bytes.saturating_add(bytes.len()) > MAX_INLINE_TOTAL_BYTES
        {
            continue;
        }
        let mime = part_mime_type(part);
        if mime.starts_with("image/") && mime != "image/svg+xml" {
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            let key = cid
                .trim()
                .trim_matches(|c| c == '<' || c == '>')
                .to_ascii_lowercase();
            cid_map.insert(key, format!("data:{mime};base64,{b64}"));
            total_raw_bytes += bytes.len();
            count += 1;
        }
    }
    cid_map
}

fn collect_attachment_meta(msg: &mail_parser::Message<'_>) -> Vec<AttachmentMeta> {
    msg.attachments()
        .enumerate()
        .map(|(index, part)| {
            let filename = part
                .attachment_name()
                .map(sanitize_filename)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("attachment-{}", index + 1));
            AttachmentMeta {
                index,
                filename,
                content_type: part_mime_type(part),
                size: part.contents().len(),
            }
        })
        .collect()
}

fn part_mime_type(part: &mail_parser::MessagePart<'_>) -> String {
    part.content_type()
        .map(|ct| match &ct.c_subtype {
            Some(sub) => format!("{}/{}", ct.c_type, sub),
            None => ct.c_type.to_string(),
        })
        .unwrap_or_else(|| "application/octet-stream".to_string())
}

fn base_sanitizer() -> ammonia::Builder<'static> {
    let mut builder = ammonia::Builder::default();
    builder
        .add_url_schemes(["cid", "data", "mailto", "http", "https"])
        .link_rel(Some("noopener noreferrer"))
        .set_tag_attribute_value("a", "target", "_blank")
        .add_tag_attributes("img", ["src", "alt", "width", "height"]);
    builder
}

fn sanitize_html(
    html: &str,
    cid_map: Arc<HashMap<String, String>>,
    allow_remote_images: bool,
) -> (String, usize) {
    let blocked = Arc::new(AtomicUsize::new(0));
    let blocked_cb = blocked.clone();
    let cids = cid_map;

    // Note: ammonia::Builder is not Clone; it is rebuilt per call (cheap set
    // population). The expensive part - the inline-image CID map, which can
    // hold several MiB of data URIs - is passed as an Arc and moved into the
    // filter closure without a deep clone.
    let mut builder = base_sanitizer();
    builder.attribute_filter(move |element, attribute, value| {
        // Strictly restrict link schemes so `data:` / `cid:` cannot survive on `<a href>`
        if element == "a" && (attribute == "href" || attribute == "xlink:href") {
            let trimmed = value.trim();
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("mailto:")
            {
                return Some(Cow::Borrowed(trimmed));
            }
            return None;
        }
        if element == "img" && attribute == "src" {
            let trimmed = value.trim();
            let lower = trimmed.to_ascii_lowercase();
            if let Some(cid) = lower.strip_prefix("cid:") {
                let key = cid.trim().trim_matches(|c| c == '<' || c == '>');
                if let Some(data_uri) = cids.get(key) {
                    return Some(Cow::Owned(data_uri.clone()));
                }
                return None;
            }
            if lower.starts_with("data:image/") && !lower.starts_with("data:image/svg") {
                return Some(Cow::Borrowed(trimmed));
            }
            if lower.starts_with("https://") || lower.starts_with("http://") {
                if allow_remote_images {
                    return Some(Cow::Borrowed(trimmed));
                }
                blocked_cb.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            return None;
        }
        Some(Cow::Borrowed(value))
    });

    let cleaned = builder.clean(html).to_string();
    (cleaned, blocked.load(Ordering::Relaxed))
}

fn wrap_srcdoc(body: &str, allow_remote_images: bool) -> String {
    let img_src = if allow_remote_images {
        "data: https: http:"
    } else {
        "data:"
    };
    format!(
        r#"<!doctype html>
<html lang="en" class="theme-dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src {img_src}; style-src 'unsafe-inline'; font-src 'none'; form-action 'none'; base-uri 'none';">
<base target="_blank">
<style>
  html.theme-dark {{
    color-scheme: dark;
    --mail-bg: #111724;
    --mail-fg: #e5eaf5;
    --mail-muted: #98a4ba;
    --mail-link: #93a5ff;
    --mail-border: rgba(255, 255, 255, 0.12);
    --mail-code-bg: #1a2234;
    --mail-quote: #6366f1;
  }}
  html.theme-light {{
    color-scheme: light;
    --mail-bg: #ffffff;
    --mail-fg: #111827;
    --mail-muted: #4b5563;
    --mail-link: #4338ca;
    --mail-border: #e5e7eb;
    --mail-code-bg: #f3f4f6;
    --mail-quote: #6366f1;
  }}
  html, body {{
    margin: 0;
    padding: 18px 20px;
    background: var(--mail-bg);
    color: var(--mail-fg);
    font: 14px/1.65 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    overflow-wrap: anywhere;
  }}
  a {{ color: var(--mail-link); }}
  hr {{ border: 0; border-top: 1px solid var(--mail-border); margin: 16px 0; }}
  blockquote {{
    margin: 12px 0;
    padding: 4px 0 4px 14px;
    border-left: 3px solid var(--mail-quote);
    color: var(--mail-muted);
  }}
  pre, code {{
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    background: var(--mail-code-bg);
    border-radius: 5px;
  }}
  code {{ padding: 1px 5px; }}
  pre {{ padding: 12px; white-space: pre-wrap; overflow-x: auto; }}
  pre code {{ background: transparent; padding: 0; }}
  img {{ max-width: 100%; height: auto; }}
  img:not([src]) {{
    display: inline-block;
    padding: 3px 8px;
    border: 1px dashed var(--mail-border);
    border-radius: 6px;
    color: var(--mail-muted);
    font-size: 12px;
  }}
  table {{ max-width: 100%; border-collapse: collapse; }}
  td, th {{ border-color: var(--mail-border); }}
</style>
</head>
<body>{body}</body>
</html>"#
    )
}

fn format_address(addr: Option<&Address<'_>>) -> Option<String> {
    let addr = addr?;
    let list: Vec<String> = match addr {
        Address::List(items) => items.iter().filter_map(format_single_addr).collect(),
        Address::Group(groups) => groups
            .iter()
            .flat_map(|g| g.addresses.iter().filter_map(format_single_addr))
            .collect(),
    };
    if list.is_empty() {
        None
    } else {
        Some(list.join(", "))
    }
}

fn format_single_addr(a: &Addr<'_>) -> Option<String> {
    match (&a.name, &a.address) {
        (Some(name), Some(email)) if !name.trim().is_empty() => Some(format!(
            "{} <{}>",
            collapse_ws(name, 120),
            collapse_ws(email, 254)
        )),
        (_, Some(email)) => Some(collapse_ws(email, 254)),
        (Some(name), None) => Some(collapse_ws(name, 120)),
        (None, None) => None,
    }
}

pub fn sanitize_filename(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("attachment")
        .trim();
    let (raw_stem, raw_extension) = match base.rsplit_once('.') {
        Some((stem, extension))
            if !stem.is_empty()
                && !extension.is_empty()
                && extension.chars().count() <= 16
                && extension
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) =>
        {
            (stem, Some(extension))
        }
        _ => (base, None),
    };
    let mut cleaned: String = raw_stem
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_or_zw(*c) && *c != '"' && *c != ';' && *c != '\0')
        .take(160)
        .collect();
    if let Some(extension) = raw_extension {
        let extension: String = extension
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .take(16)
            .collect();
        if !extension.is_empty() {
            let max_stem = 160usize.saturating_sub(extension.chars().count() + 1);
            cleaned = cleaned.chars().take(max_stem).collect();
            if cleaned.is_empty() {
                cleaned = "attachment".to_string();
            }
            cleaned.push('.');
            cleaned.push_str(&extension);
        }
    }
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "attachment.bin".to_string()
    } else {
        cleaned
    }
}

fn is_bidi_or_zw(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn collapse_ws(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    let mut len = 0usize;
    for ch in input.chars() {
        if is_bidi_or_zw(ch) {
            continue;
        }
        if ch.is_whitespace() || ch.is_control() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
                len += 1;
            }
        } else {
            out.push(ch);
            prev_ws = false;
            len += 1;
        }
        if len >= max_chars {
            break;
        }
    }
    out.trim().to_string()
}
