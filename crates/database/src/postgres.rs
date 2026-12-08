//! Bounded PostgreSQL v3 frontend-frame parsing.
//!
//! The broker calls this before retaining or inspecting a client frame. It validates the declared
//! wire length before slicing, so an attacker cannot force allocation or an out-of-bounds parse.

use pw_errs::{Error, Result};

/// Largest PostgreSQL frontend frame the protocol layer will accept.
pub const MAX_POSTGRES_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// A validated PostgreSQL v3 frontend frame borrowed from its input buffer.
#[derive(Debug, Eq, PartialEq)]
pub enum PostgresFrontendFrame<'a> {
    Query(&'a [u8]),
    Parse(&'a [u8]),
    Bind(&'a [u8]),
    Execute(&'a [u8]),
    Sync,
    Terminate,
    Password(&'a [u8]),
    Other { tag: u8, payload: &'a [u8] },
}

/// Parse one complete tagged PostgreSQL v3 frontend frame.
///
/// The caller keeps partial frames buffered. A declared frame length is inclusive of its four-byte
/// length field and exclusive of the leading message tag.
pub fn parse_frontend_frame(input: &[u8]) -> Result<PostgresFrontendFrame<'_>> {
    if input.len() < 5 {
        return Err(Error::bad_parameter("truncated PostgreSQL frontend frame"));
    }
    let tag = input[0];
    let declared = u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as usize;
    if declared < 4 {
        return Err(Error::bad_parameter(
            "invalid PostgreSQL frontend frame length",
        ));
    }
    let total = declared
        .checked_add(1)
        .ok_or_else(|| Error::bad_parameter("PostgreSQL frontend frame length overflow"))?;
    if total > MAX_POSTGRES_FRAME_BYTES {
        return Err(Error::bad_parameter(
            "PostgreSQL frontend frame exceeds size limit",
        ));
    }
    if input.len() != total {
        return Err(Error::bad_parameter(
            "incomplete or trailing PostgreSQL frontend frame",
        ));
    }
    let payload = &input[5..];
    match tag {
        b'Q' => Ok(PostgresFrontendFrame::Query(payload)),
        b'P' => Ok(PostgresFrontendFrame::Parse(payload)),
        b'B' => Ok(PostgresFrontendFrame::Bind(payload)),
        b'E' => Ok(PostgresFrontendFrame::Execute(payload)),
        b'S' if payload.is_empty() => Ok(PostgresFrontendFrame::Sync),
        b'X' if payload.is_empty() => Ok(PostgresFrontendFrame::Terminate),
        b'p' => Ok(PostgresFrontendFrame::Password(payload)),
        _ => Ok(PostgresFrontendFrame::Other { tag, payload }),
    }
}
