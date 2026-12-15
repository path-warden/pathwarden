use crate::{
    catalog::Kind, continuation_url, read_json, validate_segment, ClientConfig, Error, OktaClient,
    ReaderKey,
};
use reqwest::{Client, Request};
use serde::Deserialize;
use std::collections::HashSet;
use url::Url;

#[derive(Debug, Deserialize)]
struct AssignmentRow {
    id: String,
    #[serde(default)]
    scope: String,
}
pub struct PreparedAssignment {
    http: Client,
    request: Request,
}

impl PreparedAssignment {
    pub async fn send(self) -> Result<(), Error> {
        let response = self
            .http
            .execute(self.request)
            .await
            .map_err(|e| Error::Transport(e.to_string()))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(Error::Provider {
                status: response.status().as_u16(),
                code: response.status().to_string(),
                retry_after_secs: None,
                rate_reset_at: None,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignmentState {
    Absent,
    Direct,
    Inherited,
    Ambiguous,
}

/// This adapter is constructed only with separately configured reader and writer keys.
/// Capability-specific writer. It is deliberately separate from [`crate::OktaClient`]
/// so a serving reader never retains a signing-capable writer key.
pub struct AppAssignmentWriter {
    reader: OktaClient,
    key: ReaderKey,
    allowed_apps: HashSet<String>,
    allowed_groups: HashSet<String>,
}

impl AppAssignmentWriter {
    pub fn from_config(mut config: ClientConfig) -> Result<Self, Error> {
        config.validate()?;
        let key = ReaderKey::load(config.writer.take().ok_or(Error::WriterUnavailable)?)?;
        let app_id = config.workforce_app_id.clone();
        let reader = OktaClient::new(config)?;
        Ok(Self {
            reader,
            key,
            allowed_apps: std::iter::once(app_id).collect(),
            allowed_groups: HashSet::new(),
        })
    }

    pub fn with_allowed_targets(
        mut self,
        apps: impl IntoIterator<Item = String>,
        groups: impl IntoIterator<Item = String>,
    ) -> Self {
        self.allowed_apps = apps.into_iter().collect();
        self.allowed_groups = groups.into_iter().collect();
        self
    }

    pub fn enrolled_scope(&self) -> (&str, &str) {
        self.reader.enrolled_scope()
    }

    fn target_url(&self, kind: &Kind, id: &str) -> Result<Url, Error> {
        validate_segment(id)?;
        let allowed = match kind {
            Kind::App => self.allowed_apps.contains(id),
            Kind::Group => self.allowed_groups.contains(id),
        };
        if !allowed {
            return Err(Error::WriterUnavailable);
        }
        let mut url =
            Url::parse(self.reader.enrolled_scope().0).map_err(|_| Error::InvalidPagination)?;
        let root = match kind {
            Kind::App => "apps",
            Kind::Group => "groups",
        };
        url.path_segments_mut()
            .map_err(|_| Error::InvalidPagination)?
            .extend(["api", "v1", root, id, "users"]);
        Ok(url)
    }

    pub async fn read_target(
        &self,
        kind: &Kind,
        id: &str,
        user: &str,
    ) -> Result<AssignmentState, Error> {
        validate_segment(user)?;
        let mut next = self.target_url(kind, id)?;
        // A preview/readback cannot mint a token from the management signing key.
        let reader = self
            .reader
            .reader
            .lock()
            .map_err(|_| Error::ReaderRotationRejected)?
            .credential
            .clone();
        let token = self
            .reader
            .exchange_token(
                &reader,
                match kind {
                    Kind::App => "okta.apps.read",
                    Kind::Group => "okta.groups.read",
                },
            )
            .await?
            .value;
        next.query_pairs_mut().append_pair("limit", "200");
        let mut seen = HashSet::new();
        let mut count = 0usize;
        let mut state = AssignmentState::Absent;
        for _ in 0..crate::MAX_PAGES {
            if !seen.insert(next.clone()) {
                return Err(Error::PaginationCycle);
            }
            let response = self
                .reader
                .send_with_retry(self.reader.http.get(next.clone()).bearer_auth(&token), true)
                .await?;
            let continuation = continuation_url(response.headers(), &next)?;
            let page: Vec<AssignmentRow> = read_json(response).await?;
            count = count.saturating_add(page.len());
            if page.len() > 200 || count > crate::MAX_USERS {
                return Err(Error::PaginationLimit);
            }
            for row in page.into_iter().filter(|r| r.id == user) {
                state = match (state, kind, row.scope.as_str()) {
                    (AssignmentState::Absent, Kind::App, "GROUP") => AssignmentState::Inherited,
                    (AssignmentState::Absent, _, "USER")
                    | (AssignmentState::Absent, Kind::Group, "") => AssignmentState::Direct,
                    _ => AssignmentState::Ambiguous,
                };
            }
            let Some(url) = continuation else {
                return Ok(state);
            };
            next = url;
        }
        Err(Error::PaginationLimit)
    }

    pub async fn assignment_state(&self, user_id: &str) -> Result<AssignmentState, Error> {
        self.read_target(&Kind::App, self.enrolled_scope().1, user_id)
            .await
    }

    pub async fn prepare_target(
        &self,
        kind: &Kind,
        id: &str,
        user: &str,
        grant: bool,
    ) -> Result<PreparedAssignment, Error> {
        validate_segment(user)?;
        let mut endpoint = self.target_url(kind, id)?;
        if !grant || *kind == Kind::Group {
            endpoint
                .path_segments_mut()
                .map_err(|_| Error::InvalidPagination)?
                .push(user);
        }
        let token = self
            .reader
            .exchange_token(
                &self.key,
                match kind {
                    Kind::App => "okta.apps.manage",
                    Kind::Group => "okta.groups.manage",
                },
            )
            .await?
            .value;
        let request = match (kind, grant) {
            (Kind::App, true) => self
                .reader
                .http
                .post(endpoint)
                .bearer_auth(token)
                .json(&serde_json::json!({"id": user})),
            (Kind::App, false) => self.reader.http.delete(endpoint).bearer_auth(token),
            (Kind::Group, true) => self.reader.http.put(endpoint).bearer_auth(token),
            (Kind::Group, false) => self.reader.http.delete(endpoint).bearer_auth(token),
        }
        .build()
        .map_err(|e| Error::Transport(e.to_string()))?;
        Ok(PreparedAssignment {
            http: self.reader.http.clone(),
            request,
        })
    }

    pub async fn prepare_send(
        &self,
        user_id: &str,
        grant: bool,
    ) -> Result<PreparedAssignment, Error> {
        self.prepare_target(&Kind::App, self.enrolled_scope().1, user_id, grant)
            .await
    }
}
