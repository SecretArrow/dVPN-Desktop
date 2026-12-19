//! Minimal HTTP/1.1 framing for the management API.
//!
//! The API surface is a single `POST` endpoint carrying one JSON
//! [`ApiEnvelope`](dvpn_shared::ApiEnvelope) per connection, so a full HTTP
//! stack (hyper/axum) would be dead weight.  This module implements just
//! enough of HTTP/1.1 to be a well-behaved peer:
//!
//! * [`read_request`] reads exactly one request: header block up to the first
//!   `\r\n\r\n`, then `content-length` bytes of body.  Non-`POST` methods,
//!   missing/oversized bodies and chunked transfer encoding are rejected.
//!   The whole read is bounded by a 30 s timeout.
//! * [`write_response`] writes one response with `connection: close`,
//!   `content-type: application/json` and an exact `content-length`.
//!
//! Parse/limit failures are reported as [`DvpnError`] values with stable
//! message prefixes ([`METHOD_NOT_ALLOWED`], [`BODY_TOO_LARGE`]) that the
//! server maps to the proper HTTP status codes (405/413).

use std::time::Duration;

use dvpn_shared::{DvpnError, ErrorKind};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum accepted request header block (16 KiB is far above anything the
/// management protocol ever sends).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Whole-request read timeout.
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Message prefix marking a rejected (non-POST) method; the server maps this
/// to HTTP 405.
pub const METHOD_NOT_ALLOWED: &str = "method not allowed";

/// Message prefix marking an oversized body; the server maps this to
/// HTTP 413.
pub const BODY_TOO_LARGE: &str = "request body too large";

/// One parsed HTTP request (header names lowercased).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Case-insensitive header lookup; the first occurrence wins.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One HTTP response; headers are fixed by [`write_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Convenience constructor.
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self { status, body }
    }
}

/// Reads exactly one HTTP request from `r`.
///
/// * Reads the header block up to the first `\r\n\r\n` (capped at
///   [`MAX_HEADER_BYTES`]), then reads exactly `content-length` body bytes
///   (capped at `max_body`).
/// * Rejects methods other than `POST`, missing/invalid `Content-Length`,
///   `Transfer-Encoding: chunked` and bodies larger than `max_body`.
/// * Fails after [`READ_TIMEOUT`].
///
/// Extra bytes after the announced body are ignored: the server always
/// answers with `connection: close`, so pipelining is not supported by
/// design.
pub async fn read_request<R: AsyncRead + Unpin>(
    r: &mut R,
    max_body: usize,
) -> Result<HttpRequest, DvpnError> {
    tokio::time::timeout(READ_TIMEOUT, read_request_inner(r, max_body))
        .await
        .map_err(|_| {
            DvpnError::new(
                ErrorKind::Internal,
                "timed out reading management API request",
            )
            .retryable(true)
            .with_source("api")
        })?
}

async fn read_request_inner<R: AsyncRead + Unpin>(
    r: &mut R,
    max_body: usize,
) -> Result<HttpRequest, DvpnError> {
    // ---- header block ----
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut scanned = 0usize;
    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf[scanned..], b"\r\n\r\n") {
            break scanned + pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("request headers exceed {MAX_HEADER_BYTES} bytes"),
            )
            .with_source("api"));
        }
        // Keep a 3-byte overlap so a delimiter split across reads is found.
        scanned = buf.len().saturating_sub(3);
        let mut chunk = [0u8; 2048];
        let n = r.read(&mut chunk).await.map_err(|e| {
            DvpnError::new(ErrorKind::Internal, format!("connection read error: {e}"))
                .retryable(true)
                .with_source("api")
        })?;
        if n == 0 {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                "connection closed before the request header block was complete",
            )
            .with_source("api"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    // ---- request line + headers ----
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let (method, path, version) = parse_request_line(request_line)?;
    if method != "POST" {
        return Err(DvpnError::new(
            ErrorKind::Conflict,
            format!("{METHOD_NOT_ALLOWED}: {method} (the management API is POST-only)"),
        )
        .with_source("api"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("unsupported HTTP version '{version}'"),
        )
        .with_source("api"));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("malformed header line: {line:?}"),
            )
            .with_source("api")
        })?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    if let Some(te) = header_value(&headers, "transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                "chunked transfer encoding is not supported (send Content-Length)",
            )
            .with_source("api"));
        }
    }
    let length_str = header_value(&headers, "content-length").ok_or_else(|| {
        DvpnError::new(
            ErrorKind::InvalidConfig,
            "Content-Length header is required",
        )
        .with_source("api")
    })?;
    let content_length: usize = length_str.parse().map_err(|_| {
        DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("invalid Content-Length value {length_str:?}"),
        )
        .with_source("api")
    })?;
    if content_length > max_body {
        return Err(DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("{BODY_TOO_LARGE}: {content_length} bytes exceeds the {max_body} byte limit"),
        )
        .with_source("api"));
    }

    // ---- body ----
    let mut body: Vec<u8> = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let mut chunk = [0u8; 4096];
        let n = r.read(&mut chunk).await.map_err(|e| {
            DvpnError::new(ErrorKind::Internal, format!("connection read error: {e}"))
                .retryable(true)
                .with_source("api")
        })?;
        if n == 0 {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                "connection closed before the request body was complete",
            )
            .with_source("api"));
        }
        let want = content_length - body.len();
        let take = n.min(want);
        body.extend_from_slice(&chunk[..take]);
        if take < n {
            // Bytes beyond the announced body belong to no request we
            // support (no pipelining); stop reading.
            break;
        }
    }
    body.truncate(content_length);

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

/// Writes one HTTP response: `HTTP/1.1 <status> <reason>`, fixed headers
/// (`content-type: application/json`, `connection: close`,
/// `content-length`) and the raw body.  Callers drop the stream afterwards,
/// which closes the connection, matching `connection: close`.
pub async fn write_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    resp: HttpResponse,
) -> std::io::Result<()> {
    let mut out = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
        resp.status,
        reason_phrase(resp.status),
        resp.body.len()
    )
    .into_bytes();
    out.extend_from_slice(&resp.body);
    w.write_all(&out).await?;
    w.flush().await
}

/// Reason phrase for the statuses this server emits.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Parses `METHOD SP PATH SP VERSION`.
fn parse_request_line(line: &str) -> Result<(String, String, String), DvpnError> {
    let mut parts = line.split_whitespace();
    let invalid = || {
        DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("malformed HTTP request line: {line:?}"),
        )
        .with_source("api")
    };
    let method = parts.next().ok_or_else(invalid)?.to_string();
    let path = parts.next().ok_or_else(invalid)?.to_string();
    let version = parts.next().ok_or_else(invalid)?.to_string();
    if parts.next().is_some() || method.is_empty() || path.is_empty() {
        return Err(invalid());
    }
    Ok((method, path, version))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parses `fixture` as one request (no timeout needed: the input is a
    /// fixed slice, so reads complete immediately).
    async fn parse(fixture: &[u8], max_body: usize) -> Result<HttpRequest, DvpnError> {
        let mut cursor: &[u8] = fixture;
        read_request(&mut cursor, max_body).await
    }

    fn post_fixture(body: &str) -> Vec<u8> {
        format!(
            "POST / HTTP/1.1\r\nhost: api\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn parses_post_with_headers_and_body() {
        let req = parse(&post_fixture("{\"op\":\"ping\"}"), 1024)
            .await
            .unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/");
        assert_eq!(req.header("HOST"), Some("api"));
        // `{"op":"ping"}` is 13 bytes; the fixture computes the header from
        // the real body length, so the expectation must match it.
        assert_eq!(req.header("Content-Length"), Some("13"));
        assert_eq!(req.body, b"{\"op\":\"ping\"}".to_vec());
    }

    #[tokio::test]
    async fn body_split_across_header_boundary() {
        // One fixture where the body bytes follow the header block without
        // any extra read: the parser must take them from the buffer.
        let body = "0123456789";
        let mut fixture = format!(
            "POST /api HTTP/1.1\r\ncontent-length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        fixture.extend_from_slice(body.as_bytes());
        let req = parse(&fixture, 1024).await.unwrap();
        assert_eq!(req.path, "/api");
        assert_eq!(req.body, body.as_bytes().to_vec());
    }

    #[tokio::test]
    async fn rejects_get() {
        let err = parse(b"GET / HTTP/1.1\r\n\r\n", 1024).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict);
        assert!(err.message.starts_with(METHOD_NOT_ALLOWED), "{err}");
    }

    #[tokio::test]
    async fn rejects_missing_content_length() {
        let err = parse(b"POST / HTTP/1.1\r\nhost: api\r\n\r\n", 1024)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        assert!(err.message.contains("Content-Length"), "{err}");
    }

    #[tokio::test]
    async fn rejects_oversized_body() {
        let body = "x".repeat(64);
        let fixture = post_fixture(&body);
        let err = parse(&fixture, 32).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        assert!(err.message.starts_with(BODY_TOO_LARGE), "{err}");
        assert!(err.message.contains("exceeds"), "{err}");
    }

    #[tokio::test]
    async fn rejects_chunked_transfer_encoding() {
        let fixture = b"POST / HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n";
        let err = parse(fixture, 1024).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        assert!(err.message.contains("chunked"), "{err}");
    }

    #[tokio::test]
    async fn rejects_truncated_input() {
        // Header block never completes (no \r\n\r\n), and the slice ends.
        let err = parse(b"POST / HTTP/1.1\r\ncontent-length: 4\r\n", 1024)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        // Body announced but never delivered.
        let err = parse(b"POST / HTTP/1.1\r\ncontent-length: 8\r\n\r\nabc", 1024)
            .await
            .unwrap_err();
        assert!(err.message.contains("body was complete"), "{err}");
    }

    #[tokio::test]
    async fn rejects_malformed_request_line_and_headers() {
        let err = parse(b"NOT-HTTP\r\n\r\n", 1024).await.unwrap_err();
        assert!(err.message.contains("request line"), "{err}");
        let err = parse(b"POST / HTTP/1.1\r\nbad-header-line\r\n\r\n", 1024)
            .await
            .unwrap_err();
        assert!(err.message.contains("malformed header"), "{err}");
    }

    #[tokio::test]
    async fn reads_request_from_a_duplex_stream() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let fixture = post_fixture("{\"op\":\"ping\"}");
        client.write_all(&fixture).await.unwrap();
        let req = tokio::time::timeout(Duration::from_secs(5), read_request(&mut server, 1024))
            .await
            .expect("read should not time out")
            .unwrap();
        assert_eq!(req.body, b"{\"op\":\"ping\"}".to_vec());
    }

    #[tokio::test]
    async fn write_response_framing() {
        let mut sink: Vec<u8> = Vec::new();
        let resp = HttpResponse::new(200, b"{\"op\":\"pong\"}".to_vec());
        write_response(&mut sink, resp).await.unwrap();
        let text = String::from_utf8(sink).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(
            text.contains("content-type: application/json\r\n"),
            "{text}"
        );
        assert!(text.contains("connection: close\r\n"), "{text}");
        assert!(text.contains("content-length: 13\r\n"), "{text}");
        assert!(text.ends_with("{\"op\":\"pong\"}"), "{text}");
        // 200 OK header block is exactly the fixed header set.
        let head = &text[..text.find("\r\n\r\n").unwrap() + 4];
        assert_eq!(
            head,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: 13\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn write_response_reason_phrases() {
        for (status, phrase) in [
            (405, "Method Not Allowed"),
            (413, "Payload Too Large"),
            (429, "Too Many Requests"),
        ] {
            let mut sink: Vec<u8> = Vec::new();
            write_response(&mut sink, HttpResponse::new(status, Vec::new()))
                .await
                .unwrap();
            let text = String::from_utf8(sink).unwrap();
            assert!(
                text.contains(&format!("HTTP/1.1 {status} {phrase}")),
                "{text}"
            );
        }
    }
}
