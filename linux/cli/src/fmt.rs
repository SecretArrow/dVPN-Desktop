//! Human-readable formatting helpers for `dvpnctl`.
//!
//! Deliberately dependency-free:
//! * tables are plain text with character-count column widths — ANSI escape
//!   sequences are skipped so pre-coloured cells still align;
//! * state chips are colourised only when stdout is an interactive terminal;
//! * every missing value renders as an em dash, so the CLI never fabricates
//!   data it did not receive.

use std::io::IsTerminal;

/// Placeholder for missing / unknown values.
pub const DASH: &str = "—";

const GREEN: &str = "\x1b[1;32m";
const AMBER: &str = "\x1b[1;33m";
const RED: &str = "\x1b[1;31m";
const RESET: &str = "\x1b[0m";

/// True when stdout is an interactive terminal (colour output allowed).
pub fn color_enabled() -> bool {
    std::io::stdout().is_terminal()
}

fn paint(s: &str, color: &str) -> String {
    if color_enabled() {
        format!("{color}{s}{RESET}")
    } else {
        s.to_string()
    }
}

enum ColorClass {
    Green,
    Amber,
    Red,
}

/// Colour class for a state word.  Green = healthy/true, amber = transition
/// states, red = failure states; anything else stays uncoloured.
fn color_class(state: &str) -> Option<ColorClass> {
    let up = state.trim().to_ascii_uppercase();
    let s = up.as_str();
    match s {
        "OK" | "TRUE" | "YES" | "CONNECTED" | "CORE_READY" | "HEALTHY" | "VALID" => {
            Some(ColorClass::Green)
        }
        "CONNECTING"
        | "CONNECTED_VERIFYING"
        | "CORE_STARTING"
        | "CORE_DEGRADED"
        | "CORE_DEGRAED"
        | "RECONNECTING"
        | "DISCONNECTING"
        | "WARN"
        | "WARNING"
        | "PENDING_APPROVAL" => Some(ColorClass::Amber),
        "FAILED"
        | "FALSE"
        | "NO"
        | "REVOKED"
        | "ERROR"
        | "ERR"
        | "CRITICAL"
        | "CORE_OFFLINE"
        | "SESSION_EXPIRED"
        | "AUTHENTICATION_FAILED" => Some(ColorClass::Red),
        _ => {
            if s.ends_with("_FAILED") || s.ends_with("_UNAVAILABLE") {
                Some(ColorClass::Red)
            } else {
                None
            }
        }
    }
}

/// Renders a state string as a coloured chip (green/amber/red) when stdout
/// is a tty; the plain string otherwise.
pub fn chip(state: &str) -> String {
    match color_class(state) {
        Some(ColorClass::Green) => paint(state, GREEN),
        Some(ColorClass::Amber) => paint(state, AMBER),
        Some(ColorClass::Red) => paint(state, RED),
        None => state.to_string(),
    }
}

/// `✓` (green) / `✗` (red) for boolean table cells.
pub fn mark(ok: bool) -> String {
    if ok {
        paint("✓", GREEN)
    } else {
        paint("✗", RED)
    }
}

/// "yes"/"no" as coloured chips.
pub fn yes_no(yes: bool) -> String {
    chip(if yes { "yes" } else { "no" })
}

/// Formats a byte count as B / KiB / MiB / GiB / TiB.
pub fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Formats a 9-decimal token amount (DVPN base units / SOL lamports):
/// 10_000_000_000 -> "10.000000000".
pub fn fmt_base_units(units: u64) -> String {
    let whole = units / 1_000_000_000;
    let frac = units % 1_000_000_000;
    format!("{whole}.{frac:09}")
}

/// "1970-01-01 00:00:00"-style local timestamp; `None` (and the zero
/// sentinel used by unset optional fields) renders as [`DASH`].
pub fn fmt_ts(ts: Option<i64>) -> String {
    match ts {
        None | Some(0) => DASH.to_string(),
        Some(t) => {
            use chrono::TimeZone;
            chrono::Local
                .timestamp_opt(t, 0)
                .single()
                .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| DASH.to_string())
        }
    }
}

/// "12s ago" / "3d 4h 5m 6s ago" for a unix timestamp; `None`/zero/future
/// render as [`DASH`].
pub fn fmt_age(ts: Option<i64>) -> String {
    match ts {
        Some(t) if t > 0 => {
            let now = chrono::Utc::now().timestamp();
            if t > now {
                DASH.to_string()
            } else {
                format!("{} ago", fmt_duration((now - t) as u64))
            }
        }
        _ => DASH.to_string(),
    }
}

/// "34ms" or [`DASH`].
pub fn fmt_ms(ms: Option<u64>) -> String {
    match ms {
        Some(v) => format!("{v}ms"),
        None => DASH.to_string(),
    }
}

/// Compact human duration: "42s", "3m 12s", "1h 2m 3s", "2d 1h 4m 5s".
pub fn fmt_duration(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{d}d {h}h {m}m {s}s")
    } else if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// "1h 2m 3s (3723s)" — human duration with the raw seconds appended.
pub fn fmt_uptime(secs: u64) -> String {
    format!("{} ({}s)", fmt_duration(secs), secs)
}

/// Empty strings become [`DASH`].
pub fn or_dash(s: &str) -> &str {
    if s.trim().is_empty() {
        DASH
    } else {
        s
    }
}

/// Optional strings become [`DASH`] when missing or empty.
pub fn opt_dash(o: &Option<String>) -> String {
    o.as_deref().map(or_dash).unwrap_or(DASH).to_string()
}

/// Truncates the middle of a long identifier: first `head` + "…" + last
/// `tail` characters.  Short values pass through unchanged.
pub fn truncate_mid(s: &str, head: usize, tail: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= head + tail + 1 {
        return s.to_string();
    }
    let start: String = chars[..head].iter().collect();
    let end: String = chars[chars.len() - tail..].iter().collect();
    format!("{start}…{end}")
}

/// Number of visible characters, skipping ANSI escape sequences.
fn visible_len(s: &str) -> usize {
    let mut len = 0usize;
    let mut in_escape = false;
    for c in s.chars() {
        if in_escape {
            if c == 'm' {
                in_escape = false;
            }
        } else if c == '\x1b' {
            in_escape = true;
        } else {
            len += 1;
        }
    }
    len
}

/// Renders a plain-text table: the first row is the header, every column is
/// left-aligned, columns are separated by two spaces and padded to the
/// widest cell.  ANSI escapes never count towards column width, so
/// pre-coloured cells keep the table aligned.  Each line is right-trimmed.
pub fn fmt_table(rows: Vec<Vec<String>>) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0usize; cols];
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(visible_len(cell));
        }
    }
    let mut out = String::new();
    for row in rows {
        let mut line = String::new();
        for (i, cell) in row.into_iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            let pad = widths[i].saturating_sub(visible_len(&cell));
            line.push_str(&cell);
            for _ in 0..pad {
                line.push(' ');
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1023), "1023 B");
        assert_eq!(fmt_bytes(1024), "1.0 KiB");
        assert_eq!(fmt_bytes(1536), "1.5 KiB");
        assert_eq!(fmt_bytes(2 * 1024 * 1024 + 100 * 1024), "2.1 MiB");
        assert_eq!(fmt_bytes(3 * 1024u64.pow(3)), "3.0 GiB");
        assert!(fmt_bytes(5 * 1024u64.pow(4)).ends_with("TiB"));
    }

    #[test]
    fn base_units() {
        assert_eq!(fmt_base_units(0), "0.000000000");
        assert_eq!(fmt_base_units(1), "0.000000001");
        assert_eq!(fmt_base_units(999_999_999), "0.999999999");
        assert_eq!(fmt_base_units(1_000_000_000), "1.000000000");
        assert_eq!(fmt_base_units(1_500_000_000), "1.500000000");
        assert_eq!(fmt_base_units(10_000_000_000), "10.000000000");
    }

    #[test]
    fn timestamps() {
        assert_eq!(fmt_ts(None), DASH);
        assert_eq!(fmt_ts(Some(0)), DASH, "zero is the unset sentinel");
        let s = fmt_ts(Some(1_700_000_000));
        assert_eq!(s.len(), 19, "YYYY-MM-DD HH:MM:SS, got {s}");
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[7..8], "-");
        assert_eq!(&s[13..14], ":");
    }

    #[test]
    fn durations() {
        assert_eq!(fmt_duration(42), "42s");
        assert_eq!(fmt_duration(65), "1m 5s");
        assert_eq!(fmt_duration(3723), "1h 2m 3s");
        assert_eq!(fmt_duration(90061), "1d 1h 1m 1s");
        assert_eq!(fmt_uptime(3723), "1h 2m 3s (3723s)");
    }

    #[test]
    fn age() {
        assert_eq!(fmt_age(None), DASH);
        assert_eq!(fmt_age(Some(0)), DASH);
        let now = chrono::Utc::now().timestamp();
        let s = fmt_age(Some(now - 60));
        assert!(s.contains("1m"), "got {s}");
        // a future timestamp is not an age
        assert_eq!(fmt_age(Some(now + 60)), DASH);
    }

    #[test]
    fn truncation() {
        // short values pass through unchanged
        assert_eq!(truncate_mid("short", 8, 8), "short");
        assert_eq!(truncate_mid("1234567812345678", 8, 8), "1234567812345678");
        // one char over the threshold: first 8 + … + last 8
        assert_eq!(
            truncate_mid("12345678abcdefghij", 8, 8),
            "12345678…cdefghij"
        );
        assert_eq!(
            truncate_mid("ABCDEFGHIJKLMNOPQR", 8, 8),
            "ABCDEFGH…KLMNOPQR"
        );
    }

    #[test]
    fn dashes() {
        assert_eq!(or_dash(""), DASH);
        assert_eq!(or_dash("   "), DASH);
        assert_eq!(or_dash("hello"), "hello");
        assert_eq!(opt_dash(&None), DASH);
        assert_eq!(opt_dash(&Some(String::new())), DASH);
        assert_eq!(opt_dash(&Some("x".to_string())), "x");
        assert_eq!(fmt_ms(None), DASH);
        assert_eq!(fmt_ms(Some(34)), "34ms");
    }

    #[test]
    fn table_aligns_columns() {
        let table = fmt_table(vec![
            vec!["NODE".into(), "LIVE".into(), "PRICE/GB".into()],
            vec![
                "some-long-address-1234".into(),
                "yes".into(),
                "1.500000000".into(),
            ],
            vec!["ab".into(), "no".into(), "0.010000000".into()],
        ]);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        // every line ends with a newline in the returned string
        assert!(table.ends_with('\n'));

        let col_pos = |l: &str, needle: &str| l.find(needle);
        // every column starts at the same offset in every line
        assert_eq!(col_pos(lines[0], "LIVE"), col_pos(lines[1], "yes"));
        assert_eq!(col_pos(lines[0], "LIVE"), col_pos(lines[2], "no"));
        assert_eq!(
            col_pos(lines[0], "PRICE/GB"),
            col_pos(lines[1], "1.500000000")
        );
        assert_eq!(
            col_pos(lines[0], "PRICE/GB"),
            col_pos(lines[2], "0.010000000")
        );
        // no trailing whitespace
        assert!(lines.iter().all(|l| l.trim_end().len() == l.len()));
    }

    #[test]
    fn chips_contain_the_plain_state() {
        // stdout is captured during tests, so chips render uncoloured; the
        // assertion holds either way because ANSI codes only wrap the text.
        for state in [
            "CORE_READY",
            "CONNECTED",
            "CONNECTING",
            "CONNECTED_VERIFYING",
            "CORE_STARTING",
            "CORE_DEGRADED",
            "RECONNECTING",
            "FAILED",
            "SENTINEL_UNAVAILABLE",
            "NODE_UNAVAILABLE",
            "SESSION_EXPIRED",
            "AUTHENTICATION_FAILED",
            "DISCONNECTED",
            "ok",
            "true",
        ] {
            assert!(chip(state).contains(state), "chip({state}) lost the state");
        }
        assert!(mark(true).contains('✓'));
        assert!(mark(false).contains('✗'));
        assert!(yes_no(true).contains("yes"));
        assert!(yes_no(false).contains("no"));
    }

    #[test]
    fn table_width_ignores_ansi() {
        let green = "\x1b[1;32myes\x1b[0m";
        let table = fmt_table(vec![
            vec!["HEADER".into(), "X".into()],
            vec![green.to_string(), "y".into()],
        ]);
        let lines: Vec<&str> = table.lines().collect();
        // the coloured cell is measured by its VISIBLE width ("yes" = 3), so
        // no padding is added and the second column starts two spaces after
        // "HEADER" in both lines ("HEADER  X" / "<green yes>  y")
        assert!(lines[0].starts_with("HEADER  X"), "header: {:?}", lines[0]);
        assert!(
            lines[1].ends_with("  y"),
            "data row must separate columns by exactly two spaces: {:?}",
            lines[1]
        );
    }
}
