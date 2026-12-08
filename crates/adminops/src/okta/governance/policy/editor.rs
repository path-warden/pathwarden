use super::*;
use pw_backend::authority::AdmissionChecks;

/// Resolve a single-rule edit against the same policy revision that will be committed.
/// No read/modify/write round trip through a client, including when changing priority.
pub(super) async fn change(
    ctx: &Governance<'_>,
    cmd: PolicyCommand,
    mut current: Policy,
    catalog: &catalog::Catalog,
    checks: AdmissionChecks,
    mut conditions: Vec<Condition>,
) -> Result<Value> {
    use PolicyCommand::*;
    let old_version = current.version;
    let locate = |rules: &[Rule], priority| {
        rules
            .iter()
            .position(|r| r.priority == priority)
            .ok_or_else(|| Error::not_found("import rule priority not found"))
    };
    let (mut rules, expected_catalog, preview, event) = match cmd {
        Preview {
            rules,
            catalog_version,
        } => (rules, catalog_version, true, ""),
        Apply {
            rules,
            expected_version,
            catalog_version,
        }
        | Import {
            rules,
            expected_version,
            catalog_version,
        } => {
            check_version(expected_version, old_version)?;
            (rules, catalog_version, false, "okta.policy.replace")
        }
        CreateRule {
            rule,
            expected_version,
            catalog_version,
            dry_run,
        } => {
            check_version(expected_version, old_version)?;
            if current.rules.iter().any(|r| r.priority == rule.priority) {
                return Err(Error::already_exists("import rule priority already exists"));
            }
            current.rules.push(rule);
            (
                current.rules,
                catalog_version,
                dry_run,
                "okta.policy.rule.created",
            )
        }
        UpdateRule {
            priority,
            rule,
            expected_version,
            catalog_version,
            dry_run,
        } => {
            check_version(expected_version, old_version)?;
            let index = locate(&current.rules, priority)?;
            if priority != rule.priority
                && current.rules.iter().any(|r| r.priority == rule.priority)
            {
                return Err(Error::already_exists("import rule priority already exists"));
            }
            current.rules[index] = rule;
            (
                current.rules,
                catalog_version,
                dry_run,
                "okta.policy.rule.updated",
            )
        }
        DeleteRule {
            priority,
            expected_version,
            catalog_version,
            dry_run,
        } => {
            check_version(expected_version, old_version)?;
            let index = locate(&current.rules, priority)?;
            current.rules.swap_remove(index);
            (
                current.rules,
                catalog_version,
                dry_run,
                "okta.policy.rule.deleted",
            )
        }
        Read | Hierarchy | SetChildren { .. } | Owners { .. } => return Err(Error::internal("not a rule edit")),
    };
    check_catalog(expected_catalog, catalog.version)?;
    if catalog.version == 0 {
        return Err(Error::bad_parameter(
            "refresh the catalog before projecting import rules",
        ));
    }
    rules.sort_unstable_by_key(|r| r.priority);
    let version = next_version(old_version)?;
    let lists = materialize(&current.lists, &rules, &catalog.targets, version)?;
    let (impacts, fences) =
        super::super::impact::assess(ctx, &current.lists, &lists, catalog).await?;
    conditions.extend(fences);
    let mut next = Policy {
        rules,
        lists,
        version: if preview { old_version } else { version },
        catalog_version: expected_catalog,
        hierarchy: current.hierarchy,
    };
    hierarchy::prune(&mut next.hierarchy,&current.lists,&next.lists);
    if preview {
        ctx.verify(checks, conditions).await?;
    } else {
        ctx.save(
            ctx.key("policy", "current"),
            &next,
            checks,
            conditions,
            event,
        )
        .await?;
    }
    let mut view = view(ctx, &next)?;
    view["impacts"] =
        serde_json::to_value(impacts).map_err(|_| Error::internal("encode policy impacts"))?;
    Ok(view)
}
