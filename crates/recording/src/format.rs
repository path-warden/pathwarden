//! Recording wire format (specs/session-recording §4).
//!
//! Recordings are stored as JSON-lines of [`StoredEvent`], each carrying a millisecond offset from
//! session start (REQ-006) and the event's **raw bytes** (base64-encoded), so the output stream
//! reassembles byte-for-byte regardless of UTF-8 validity (REQ-007). For playback and offline
//! export the stored events render to standard **asciicast v2** — a header object followed by
//! `[seconds, code, data]` event lines — for which self-contained players exist.

use base64::Engine;
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};

/// The kind of a recorded event. Renders to the asciicast v2 code: output → `"o"`, resize → `"r"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCode {
    Output,
    Resize,
}

impl EventCode {
    /// The asciicast v2 single-character code.
    pub fn asciicast_code(self) -> &'static str {
        match self {
            EventCode::Output => "o",
            EventCode::Resize => "r",
        }
    }
}

/// One recorded event: a monotonic offset from session start, a code, and the raw event bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEvent {
    /// Milliseconds since the session started (REQ-006).
    pub offset_ms: u64,
    pub code: EventCode,
    /// Base64 (standard alphabet) of the raw event bytes. For [`EventCode::Output`] these are the
    /// terminal output bytes; for [`EventCode::Resize`] they are the ASCII `"COLSxROWS"` geometry.
    pub b64: String,
}

impl StoredEvent {
    /// A terminal-output event.
    pub fn output(offset_ms: u64, data: &[u8]) -> Self {
        StoredEvent {
            offset_ms,
            code: EventCode::Output,
            b64: base64::engine::general_purpose::STANDARD.encode(data),
        }
    }

    /// A terminal-resize event.
    pub fn resize(offset_ms: u64, cols: u16, rows: u16) -> Self {
        StoredEvent {
            offset_ms,
            code: EventCode::Resize,
            b64: base64::engine::general_purpose::STANDARD.encode(format!("{cols}x{rows}")),
        }
    }

    /// The raw event bytes.
    pub fn data(&self) -> Result<Vec<u8>> {
        base64::engine::general_purpose::STANDARD
            .decode(self.b64.as_bytes())
            .map_err(|e| Error::internal(format!("recording event decode: {e}")))
    }

    /// Encode as a single JSON line (no trailing newline).
    pub fn to_json_line(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| Error::internal(format!("recording encode: {e}")))
    }

    /// Parse one JSON line.
    pub fn from_json_line(line: &str) -> Result<Self> {
        serde_json::from_str(line).map_err(|e| Error::internal(format!("recording decode: {e}")))
    }

    /// Render as an asciicast v2 event line: `[seconds, code, data]`. Output bytes are decoded as
    /// UTF-8 (lossily) for the player; this display rendering is distinct from the byte-exact stored
    /// form returned by [`data`](StoredEvent::data).
    pub fn to_asciicast_line(&self) -> Result<String> {
        let raw = self.data()?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let tuple = (
            self.offset_ms as f64 / 1000.0,
            self.code.asciicast_code(),
            text,
        );
        serde_json::to_string(&tuple).map_err(|e| Error::internal(format!("asciicast encode: {e}")))
    }
}

/// An asciicast v2 header, emitted first on stream/export (specs/session-recording §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsciicastHeader {
    pub version: u8,
    pub width: u16,
    pub height: u16,
    /// Unix seconds of the session start.
    pub timestamp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

impl AsciicastHeader {
    /// A v2 header with the given geometry and start time. Geometry of `0` falls back to a sane
    /// default (80x24) so a non-PTY (`exec`) recording still renders.
    pub fn new(width: u16, height: u16, timestamp: u64, title: Option<String>) -> Self {
        AsciicastHeader {
            version: 2,
            width: if width == 0 { 80 } else { width },
            height: if height == 0 { 24 } else { height },
            timestamp,
            title,
        }
    }

    /// Render as the first line of a `.cast` file (no trailing newline).
    pub fn to_json_line(&self) -> Result<String> {
        serde_json::to_string(self)
            .map_err(|e| Error::internal(format!("asciicast header encode: {e}")))
    }
}

/// Concatenate the raw output bytes of the given events in order — the byte-exact transcript
/// (REQ-007). Non-output events are skipped.
pub fn reassemble_output(events: &[StoredEvent]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for ev in events {
        if ev.code == EventCode::Output {
            out.extend_from_slice(&ev.data()?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[test]
    fn output_event_roundtrips_raw_bytes() -> TestResult {
        // Include a non-UTF-8 byte to prove byte-exactness (REQ-007).
        let raw = &[0x68, 0x69, 0xff, 0x0a];
        let ev = StoredEvent::output(1234, raw);
        assert_eq!(ev.offset_ms, 1234);
        assert_eq!(ev.code, EventCode::Output);
        assert_eq!(ev.data()?, raw);
        let line = ev.to_json_line()?;
        assert_eq!(StoredEvent::from_json_line(&line)?, ev);
        Ok(())
    }

    #[test]
    fn resize_event_encodes_geometry() -> TestResult {
        let ev = StoredEvent::resize(500, 120, 40);
        assert_eq!(ev.code, EventCode::Resize);
        assert_eq!(ev.data()?, b"120x40");
        Ok(())
    }

    #[test]
    fn asciicast_line_has_seconds_code_and_text() -> TestResult {
        let ev = StoredEvent::output(1500, b"hello\r\n");
        assert_eq!(ev.to_asciicast_line()?, r#"[1.5,"o","hello\r\n"]"#);
        let r = StoredEvent::resize(0, 80, 24);
        assert_eq!(r.to_asciicast_line()?, r#"[0.0,"r","80x24"]"#);
        Ok(())
    }

    #[test]
    fn header_defaults_zero_geometry() -> TestResult {
        let h = AsciicastHeader::new(0, 0, 1751856000, Some("t".into()));
        assert_eq!(h.width, 80);
        assert_eq!(h.height, 24);
        let line = h.to_json_line()?;
        assert!(line.contains("\"version\":2"));
        assert!(line.contains("\"width\":80"));
        assert!(line.contains("\"timestamp\":1751856000"));
        Ok(())
    }

    #[test]
    fn reassemble_concatenates_output_in_order_skipping_resizes() -> TestResult {
        let events = vec![
            StoredEvent::output(0, b"ab"),
            StoredEvent::resize(10, 100, 30),
            StoredEvent::output(20, b"cd"),
            StoredEvent::output(30, &[0xff]),
        ];
        assert_eq!(
            reassemble_output(&events)?,
            vec![b'a', b'b', b'c', b'd', 0xff]
        );
        Ok(())
    }
}
