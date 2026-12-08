use pw_identity::{Identity, Traits};
use pw_rbac::{Action, Labels, ResourceKind, Role, RoleChecker};

const MANAGEMENT_ROLE: &str =
    include_str!("../../../examples/wp6/roles/management-read.json");
const INFRASTRUCTURE_ROLE: &str =
    include_str!("../../../examples/wp6/roles/infrastructure-operator.json");
const DENY_ROLE: &str =
    include_str!("../../../examples/wp6/roles/second-role-scope-deny.json");

fn roles() -> Result<Vec<Role>, serde_json::Error> {
    [MANAGEMENT_ROLE, INFRASTRUCTURE_ROLE, DENY_ROLE]
        .into_iter()
        .map(serde_json::from_str)
        .collect()
}

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

fn identity(roles: &[&str], traits: &[(&str, &[&str])], mfa_verified: bool) -> Identity {
    let traits = traits
        .iter()
        .map(|(key, values)| {
            (
                (*key).to_string(),
                values.iter().map(|value| (*value).to_string()).collect(),
            )
        })
        .collect::<Traits>();
    Identity {
        username: "alice".into(),
        roles: roles.iter().map(|role| (*role).to_string()).collect(),
        traits,
        mfa_verified,
    }
}

#[test]
fn destination_fixture_exercises_target_scoped_access_and_missing_inputs() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = roles()?;
    let checker = RoleChecker::new(fixture.clone());
    let management = identity(
        &["management-read"],
        &[("scope", &["engineering", "finance"])],
        false,
    );
    let engineering_role = labels(&[("scope", "engineering")]);
    let finance_role = labels(&[("scope", "finance")]);
    let production_role = labels(&[("scope", "production")]);

    assert!(checker
        .prefilter_access(
            &management,
            ResourceKind::Role,
            Action::Read,
            &engineering_role,
        )
        .is_ok());
    assert!(checker
        .prefilter_access(
            &management,
            ResourceKind::Role,
            Action::List,
            &finance_role,
        )
        .is_ok());
    assert!(checker
        .prefilter_access(
            &management,
            ResourceKind::Role,
            Action::Read,
            &production_role,
        )
        .is_err());
    assert!(checker
        .prefilter_access(&management, ResourceKind::Role, Action::Read, &Labels::new())
        .is_err());

    let multi_role = identity(
        &["management-read", "second-role-scope-deny"],
        &[("scope", &["engineering"])],
        false,
    );
    assert!(checker
        .prefilter_access(
            &multi_role,
            ResourceKind::Role,
            Action::Read,
            &engineering_role,
        )
        .is_err());
    assert!(checker
        .prefilter_access(
            &multi_role,
            ResourceKind::Role,
            Action::Read,
            &Labels::new(),
        )
        .is_err());

    let infrastructure = identity(
        &["infrastructure-operator"],
        &[
            ("kubernetes_clusters", &["staging", "production"]),
            ("logins", &["ubuntu"]),
            ("username", &["alice"]),
        ],
        true,
    );
    let linux_node = labels(&[("os", "linux"), ("owner", "alice")]);
    let staging = labels(&[("cluster", "staging")]);
    assert!(checker
        .prefilter_login(
            &infrastructure,
            &pw_rbac::Node {
                name: "worker-1".into(),
                labels: linux_node.clone(),
            },
            "ubuntu",
        )
        .is_ok());
    assert!(checker
        .prefilter_login(
            &infrastructure,
            &pw_rbac::Node {
                name: "worker-1".into(),
                labels: linux_node,
            },
            "root",
        )
        .is_err());
    assert!(checker
        .prefilter_access(
            &infrastructure,
            ResourceKind::KubeCluster,
            Action::Read,
            &staging,
        )
        .is_ok());
    assert!(checker
        .prefilter_access(
            &infrastructure,
            ResourceKind::KubeCluster,
            Action::Exec,
            &staging,
        )
        .is_ok());

    let missing_trait = identity(&["infrastructure-operator"], &[("logins", &["ubuntu"])], true);
    assert!(checker
        .prefilter_access(
            &missing_trait,
            ResourceKind::KubeCluster,
            Action::Read,
            &staging,
        )
        .is_err());

    let without_mfa = identity(
        &["infrastructure-operator"],
        &[
            ("kubernetes_clusters", &["staging"]),
            ("logins", &["ubuntu"]),
            ("username", &["alice"]),
        ],
        false,
    );
    assert!(checker
        .prefilter_access(
            &without_mfa,
            ResourceKind::KubeCluster,
            Action::Read,
            &staging,
        )
        .is_err());

    Ok(())
}

#[test]
fn destination_fixture_has_no_accidental_trait_or_group_grant() -> Result<(), Box<dyn std::error::Error>> {
    let checker = RoleChecker::new(roles()?);
    let no_groups = identity(
        &["infrastructure-operator"],
        &[("logins", &["ubuntu"]), ("username", &["alice"])],
        true,
    );
    let cluster = labels(&[("cluster", "staging")]);
    assert!(checker
        .prefilter_access(&no_groups, ResourceKind::KubeCluster, Action::Read, &cluster)
        .is_err());

    let wrong_owner = identity(
        &["infrastructure-operator"],
        &[
            ("kubernetes_clusters", &["staging"]),
            ("logins", &["ubuntu"]),
            ("username", &["alice"]),
        ],
        true,
    );
    assert!(checker
        .prefilter_access(
            &wrong_owner,
            ResourceKind::Node,
            Action::Ssh,
            &labels(&[("os", "linux"), ("owner", "bob")]),
        )
        .is_err());
    Ok(())
}
