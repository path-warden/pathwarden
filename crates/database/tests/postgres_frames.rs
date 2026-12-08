use pw_database::{parse_frontend_frame, PostgresFrontendFrame, MAX_POSTGRES_FRAME_BYTES};
use pw_test_support::TestResult;

fn frame(tag: u8, payload: &[u8]) -> TestResult<Vec<u8>> {
    let length = u32::try_from(payload.len() + 4)?;
    let mut bytes = Vec::with_capacity(payload.len() + 5);
    bytes.push(tag);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

#[test]
fn parses_query_and_control_frames_without_copying_payload() -> TestResult {
    let query = frame(b'Q', b"select 1\0")?;
    assert_eq!(
        parse_frontend_frame(&query)?,
        PostgresFrontendFrame::Query(b"select 1\0")
    );
    assert_eq!(
        parse_frontend_frame(&frame(b'S', b"")?)?,
        PostgresFrontendFrame::Sync
    );
    assert_eq!(
        parse_frontend_frame(&frame(b'X', b"")?)?,
        PostgresFrontendFrame::Terminate
    );
    Ok(())
}

#[test]
fn rejects_invalid_truncated_and_oversized_frames_before_payload_processing() -> TestResult {
    assert!(parse_frontend_frame(&[]).is_err());
    assert!(parse_frontend_frame(&[b'Q', 0, 0, 0, 3]).is_err());
    assert!(parse_frontend_frame(&[b'Q', 0, 0, 0, 8]).is_err());
    let declared = u32::try_from(MAX_POSTGRES_FRAME_BYTES)?;
    let oversized_header = [
        b'Q',
        declared.to_be_bytes()[0],
        declared.to_be_bytes()[1],
        declared.to_be_bytes()[2],
        declared.to_be_bytes()[3],
    ];
    assert!(parse_frontend_frame(&oversized_header).is_err());
    let mut trailing = frame(b'Q', b"x")?;
    trailing.push(0);
    assert!(parse_frontend_frame(&trailing).is_err());
    Ok(())
}
