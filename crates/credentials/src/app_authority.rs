//! Durable, reviewed app grants for app-scoped credential issuance.
use pw_adminops::relays::{AppEntryDto, RelayDef, RELAY_CATALOG_GENERATION_KEY, RELAY_DEF_PREFIX};
use pw_backend::{authority::AdmissionChecks, Backend, Condition, Item};
use pw_errs::{Error, Result};
use pw_identity::AuthContext;
use pw_rbac::{Action, ActionAdmission, Labels, ResourceKind};
use std::sync::Arc;

fn valid_node_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn target_port_allowed(app: &AppEntryDto, target_port: u16) -> Result<()> {
    pw_app::validate_target_port(
        &app.uri,
        target_port,
        app.tcp_ports.iter().map(|port| pw_app::TcpPort {
            port: *port,
            end_port: 0,
        }),
    )
}

fn validate_def(item: &Item) -> Result<RelayDef> {
    let suffix = item
        .key
        .strip_prefix(RELAY_DEF_PREFIX)
        .ok_or_else(|| Error::access_denied("invalid relay definition key"))?;
    if suffix.is_empty() || suffix.contains('/') {
        return Err(Error::access_denied("invalid relay definition key"));
    }
    let def: RelayDef = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("malformed relay definition"))?;
    if def.node_name != suffix || !valid_node_name(&def.node_name) {
        return Err(Error::access_denied("mismatched relay definition"));
    }
    for app in &def.apps {
        if app.name.trim().is_empty()
            || app.uri.trim().is_empty()
            || !validate_uri(&app.uri)
            || app.cluster_hostname.as_deref().is_some_and(str::is_empty)
        {
            return Err(Error::access_denied("malformed relay application"));
        }
        if app.tcp_ports.contains(&0) {
            return Err(Error::access_denied(
                "invalid relay application port policy",
            ));
        }
    }
    Ok(def)
}

fn validate_uri(uri: &str) -> bool {
    let Ok(uri) = uri.parse::<http::Uri>() else {
        return false;
    };
    matches!(uri.scheme_str(), Some("tcp" | "http" | "https"))
        && uri.host().is_some_and(|host| !host.is_empty())
        && uri.port_u16() != Some(0)
}

async fn durable_catalog(backend: &Arc<dyn Backend>) -> Result<(Vec<(Item, RelayDef)>, Item)> {
    let catalog = match backend.get(RELAY_CATALOG_GENERATION_KEY).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => {
            return Err(Error::unavailable(
                "relay catalog generation is not initialized",
            ))
        }
        Err(error) => return Err(error),
    };
    if catalog.value.is_empty() {
        return Err(Error::unavailable("relay catalog generation is malformed"));
    }
    let items = backend
        .get_range(RELAY_DEF_PREFIX, "/relay_defs0", 0)
        .await?;
    let mut defs = Vec::with_capacity(items.len());
    for item in items {
        let definition = validate_def(&item)?;
        defs.push((item, definition));
    }
    Ok((defs, catalog))
}
/// Resolve the reviewed application and evaluate its connect action against the
/// concrete catalog labels. This is used before delegated approval is admitted;
/// the signing path repeats the full check at release time.
pub(crate) async fn connect_admission(
    state: &crate::CredentialAuthorityDeps,
    parent: &AuthContext,
    name: &str,
    target_port: u16,
) -> Result<ActionAdmission> {
    let identity = parent.identity();
    let authority = state.roles.authority(&identity.roles).await?;
    let explicit = authority.defines_action(ResourceKind::App, Action::Connect);
    let (defs, catalog) = durable_catalog(&state.backend).await?;
    let mut fences = vec![Condition::Revision {
        key: catalog.key,
        revision: catalog.revision,
    }];
    let mut found = false;
    let mut delegated = false;
    for (item, def) in defs {
        for app in def.apps {
            if app.name != name && app.cluster_hostname.as_deref() != Some(name) {
                continue;
            }
            target_port_allowed(&app, target_port)?;
            if !app.required_roles.is_empty()
                && !app
                    .required_roles
                    .iter()
                    .any(|r| identity.roles.contains(r))
            {
                return Err(Error::access_denied("parent lacks the app's required role"));
            }
            let mut labels = Labels::from([("name".into(), app.name)]);
            if let Some(host) = app.cluster_hostname {
                labels.insert("cluster_hostname".into(), host);
            }
            if authority.requires_step_up(identity, ResourceKind::App, Action::Read, &labels)? {
                return Err(Error::mfa_required(
                    "application read requires separate approval",
                ));
            }
            if explicit {
                delegated |= authority.requires_step_up(
                    identity,
                    ResourceKind::App,
                    Action::Connect,
                    &labels,
                )?;
            }
            fences.push(Condition::Revision {
                key: item.key.clone(),
                revision: item.revision.clone(),
            });
            found = true;
        }
    }
    if !found {
        return Err(Error::access_denied(
            "app is not served by a reviewed relay",
        ));
    }
    let digest = delegated.then(|| authority.policy_digest()).transpose()?;
    let mut checks = authority.checks;
    checks.add_conditions(fences);
    Ok(match digest {
        Some(policy_digest) => ActionAdmission::Delegated {
            checks,
            policy_digest,
        },
        None => ActionAdmission::Ordinary(checks),
    })
}

/// Authorize a parent context against the current reviewed relay catalog.
/// The returned predicates must be carried into the caller's CA conditional publication.
pub(crate) async fn authorize_app(
    state: &crate::CredentialAuthorityDeps,
    parent: &AuthContext,
    name: &str,
    target_port: u16,
    delegated_capability: bool,
) -> Result<AdmissionChecks> {
    match connect_admission(state, parent, name, target_port).await? {
        ActionAdmission::Ordinary(checks) => Ok(checks),
        ActionAdmission::Delegated { checks, .. } if delegated_capability => Ok(checks),
        ActionAdmission::Delegated { .. } => Err(Error::mfa_required(
            "app connect requires delegated approval",
        )),
    }
}
