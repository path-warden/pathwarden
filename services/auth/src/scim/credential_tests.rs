use super::*;
use serde_json::json;

// A deployment with overlapping app registrations must not start even when the
// collision is between one app's retiring key and another app's current key.
#[test]
fn okta09_rejects_cross_app_rotation_collisions() {
    let registration = |current, previous| json!({"cluster":"test","org_id":"org-a","org_origin":"https://idp.test","workforce_app_id":"app-a","immutable_id_attribute":"externalId","token":current,"previous_token":previous});
    let config = json!({"tenant/one":registration("first", "shared"), "tenant/two":registration("shared", "second")});
    assert!(ScimCredentials::from_json(&config.to_string()).is_err());
}
