use super::*;
#[test]
fn rejects_credential_bearing_ambiguous_or_cross_feed_cursors(
) -> Result<(), Box<dyn std::error::Error>> {
    let page = Url::parse("https://fixture.invalid/api/v1/logs")?;
    for raw in [
        "https://other.invalid/api/v1/logs?after=x",
        "https://user@fixture.invalid/api/v1/logs?after=x",
        "/api/v1/users?after=x",
        "?after=x&since=y",
        "?after=x&after=y",
        "?after=x&sortOrder=DESCENDING",
        "?after=x&limit=101",
        "?after=x#frag",
    ] {
        assert!(continuation(&page, raw, true).is_err(), "accepted {raw}");
    }
    assert_eq!(
        continuation(&page, "?after=opaque%2B1&sortOrder=ASCENDING", true)?.query(),
        Some("after=opaque%2B1&sortOrder=ASCENDING")
    );
    Ok(())
}
