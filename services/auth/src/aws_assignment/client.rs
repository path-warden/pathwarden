//! Region-pinned IAM Identity Center assignment API client.
use jiff::Timestamp;
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{env, fmt, time::Duration};

const SERVICE: &str = "sso";
const MAX_BODY: usize = 2 * 1024 * 1024;
const MAX_PAGES: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Edge {
    pub instance_arn: String,
    pub account_id: String,
    pub permission_set_arn: String,
    pub principal_type: String,
    pub principal_id: String,
}

impl Edge {
    fn validate(&self) -> Result<(), ClientError> {
        if !self.instance_arn.starts_with("arn:")
            || !self.permission_set_arn.starts_with("arn:")
            || self.account_id.len() != 12
            || !self.account_id.bytes().all(|b| b.is_ascii_digit())
            || !matches!(self.principal_type.as_str(), "USER" | "GROUP")
            || self.principal_id.is_empty()
            || self.principal_id.len() > 256
        {
            return Err(ClientError::InvalidInput);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CredentialRefs {
    pub access_key_id_env: String,
    pub secret_access_key_env: String,
    pub session_token_env: Option<String>,
}

#[derive(Clone)]
struct Credentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

impl CredentialRefs {
    fn load(&self) -> Result<Credentials, ClientError> {
        let access_key_id =
            env::var(&self.access_key_id_env).map_err(|_| ClientError::CredentialsUnavailable)?;
        let secret_access_key = env::var(&self.secret_access_key_env)
            .map_err(|_| ClientError::CredentialsUnavailable)?;
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            return Err(ClientError::CredentialsUnavailable);
        }
        let session_token = match &self.session_token_env {
            Some(name) => {
                let token = env::var(name).map_err(|_| ClientError::CredentialsUnavailable)?;
                if token.is_empty() {
                    return Err(ClientError::CredentialsUnavailable);
                }
                Some(token)
            }
            None => None,
        };
        Ok(Credentials {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    #[serde(rename = "AccountId")]
    account_id: String,
    #[serde(rename = "PermissionSetArn")]
    permission_set_arn: String,
    #[serde(rename = "PrincipalType")]
    principal_type: String,
    #[serde(rename = "PrincipalId")]
    principal_id: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentStatus {
    #[serde(rename = "Status")]
    status: String,
    #[serde(rename = "RequestId")]
    request_id: String,
    #[serde(rename = "CreatedDate")]
    _created_date: Option<f64>,
    #[serde(rename = "FailureReason")]
    failure_reason: Option<String>,
    #[serde(rename = "TargetId")]
    target_id: String,
    #[serde(rename = "TargetType")]
    target_type: String,
    #[serde(rename = "PermissionSetArn")]
    permission_set_arn: String,
    #[serde(rename = "PrincipalId")]
    principal_id: String,
    #[serde(rename = "PrincipalType")]
    principal_type: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListResponse {
    #[serde(rename = "AccountAssignments")]
    assignments: Vec<Assignment>,
    #[serde(rename = "NextToken")]
    next_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationResponse {
    #[serde(rename = "AccountAssignmentCreationStatus")]
    creation: Option<AssignmentStatus>,
    #[serde(rename = "AccountAssignmentDeletionStatus")]
    deletion: Option<AssignmentStatus>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    Pending {
        operation_id: String,
        edge: Edge,
    },
    Succeeded {
        operation_id: String,
        edge: Edge,
    },
    Failed {
        operation_id: String,
        edge: Edge,
        reason: String,
    },
}

#[derive(Debug)]
pub enum ClientError {
    InvalidInput,
    CredentialsUnavailable,
    Transport,
    Response,
    PayloadTooLarge,
    Provider,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid AWS assignment input",
            Self::CredentialsUnavailable => "AWS credentials unavailable",
            Self::Transport => "AWS transport failed",
            Self::Response => "invalid AWS response",
            Self::PayloadTooLarge => "AWS response too large",
            Self::Provider => "AWS provider request failed",
        })
    }
}
impl std::error::Error for ClientError {}

#[derive(Clone)]
pub(super) struct Client {
    region: String,
    reader: Credentials,
    writer: Option<Credentials>,
    http: reqwest::Client,
    #[cfg(test)]
    endpoint: String,
}

impl Client {
    pub(super) fn new(
        region: &str,
        reader: &CredentialRefs,
        writer: Option<&CredentialRefs>,
    ) -> pw_errs::Result<Self> {
        if !valid_region(region) {
            return Err(pw_errs::Error::access_denied("invalid AWS region"));
        }
        let reader = reader
            .load()
            .map_err(|_| pw_errs::Error::access_denied("AWS credentials unavailable"))?;
        let writer = writer
            .map(CredentialRefs::load)
            .transpose()
            .map_err(|_| pw_errs::Error::access_denied("AWS credentials unavailable"))?;
        if writer
            .as_ref()
            .is_some_and(|w| w.access_key_id == reader.access_key_id)
        {
            return Err(pw_errs::Error::access_denied(
                "AWS reader and writer credentials must differ",
            ));
        }
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| pw_errs::Error::unavailable("AWS transport unavailable"))?;
        Ok(Self {
            region: region.to_owned(),
            reader,
            writer,
            http,
            #[cfg(test)]
            endpoint: String::new(),
        })
    }
    #[cfg(test)]
    pub(super) fn fixture(endpoint: String) -> Self {
        let mk = |id: &str, secret: &str| Credentials {
            access_key_id: id.into(),
            secret_access_key: secret.into(),
            session_token: Some("fixture-session-token".into()),
        };
        Self {
            region: "us-east-1".into(),
            reader: mk("fixture-reader", "fixture-reader-secret"),
            writer: Some(mk("fixture-writer", "fixture-writer-secret")),
            http: reqwest::Client::new(),
            endpoint,
        }
    }
    async fn call<T: serde::Serialize>(
        &self,
        credentials: &Credentials,
        action: &str,
        body: &T,
    ) -> Result<serde_json::Value, ClientError> {
        let payload = serde_json::to_vec(body).map_err(|_| ClientError::Response)?;
        let hash = hex::encode(Sha256::digest(&payload));
        let host = format!("sso.{}.amazonaws.com", self.region);
        #[cfg(test)]
        let url = if self.endpoint.is_empty() {
            format!("https://{host}/")
        } else {
            self.endpoint.clone()
        };
        #[cfg(not(test))]
        let url = format!("https://{host}/");
        let now = Timestamp::now();
        let amz_date = now.strftime("%Y%m%dT%H%M%SZ").to_string();
        let date = now.strftime("%Y%m%d").to_string();
        let target = format!("SWBExternalService.{action}");
        let signed = if credentials.session_token.is_some() {
            "content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
        } else {
            "content-type;host;x-amz-date;x-amz-target"
        };
        let canonical_headers = if let Some(token) = &credentials.session_token {
            format!("content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-security-token:{token}\nx-amz-target:{target}\n")
        } else {
            format!("content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-target:{target}\n")
        };
        let canonical = format!("POST\n/\n\n{canonical_headers}\n{signed}\n{hash}");
        let scope = format!("{date}/{}/{SERVICE}/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let k_date = hmac::sign(
            &hmac::Key::new(
                hmac::HMAC_SHA256,
                format!("AWS4{}", credentials.secret_access_key).as_bytes(),
            ),
            date.as_bytes(),
        );
        let k_region = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, k_date.as_ref()),
            self.region.as_bytes(),
        );
        let k_service = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, k_region.as_ref()),
            SERVICE.as_bytes(),
        );
        let k_signing = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, k_service.as_ref()),
            b"aws4_request",
        );
        let signature = hex::encode(
            hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, k_signing.as_ref()),
                string_to_sign.as_bytes(),
            )
            .as_ref(),
        );
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
            credentials.access_key_id
        );
        let mut request = self
            .http
            .post(url)
            .header("host", &host)
            .header("content-type", "application/x-amz-json-1.1")
            .header("x-amz-date", amz_date)
            .header("x-amz-target", target)
            .header("authorization", authorization)
            .body(payload);
        if let Some(token) = &credentials.session_token {
            request = request.header("x-amz-security-token", token);
        }
        let mut response = request.send().await.map_err(|_| ClientError::Transport)?;
        let status = response.status();
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ClientError::Transport)? {
            if bytes.len().saturating_add(chunk.len()) > MAX_BODY {
                return Err(ClientError::PayloadTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            return Err(ClientError::Provider);
        }
        serde_json::from_slice(&bytes).map_err(|_| ClientError::Response)
    }

    pub async fn present(&self, edge: &Edge) -> Result<bool, ClientError> {
        edge.validate()?;
        let mut token: Option<String> = None;
        let mut found = false;
        for _ in 0..MAX_PAGES {
            let body = ListBody {
                instance_arn: &edge.instance_arn,
                account_id: &edge.account_id,
                permission_set_arn: &edge.permission_set_arn,
                next_token: token.as_deref(),
            };
            let value = self
                .call(&self.reader, "ListAccountAssignments", &body)
                .await?;
            if value
                .get("NextToken")
                .is_some_and(serde_json::Value::is_null)
            {
                return Err(ClientError::Response);
            }
            let response: ListResponse =
                serde_json::from_value(value).map_err(|_| ClientError::Response)?;
            for item in response.assignments {
                if item.account_id != edge.account_id
                    || item.permission_set_arn != edge.permission_set_arn
                    || !matches!(item.principal_type.as_str(), "USER" | "GROUP")
                    || item.principal_id.is_empty()
                    || item.principal_id.len() > 256
                    || item.principal_id.bytes().any(|b| b.is_ascii_control())
                {
                    return Err(ClientError::Response);
                }
                if item.principal_type == edge.principal_type
                    && item.principal_id == edge.principal_id
                {
                    found = true;
                }
            }
            let next = response.next_token;
            match next.as_deref() {
                None => return Ok(found),
                Some(value)
                    if value.is_empty()
                        || value.len() > 2048
                        || token.as_deref() == Some(value) =>
                {
                    return Err(ClientError::Response)
                }
                Some(_) => token = next,
            }
        }
        Err(ClientError::Response)
    }
    fn validate_status(
        status: &AssignmentStatus,
        edge: &Edge,
        id: Option<&str>,
    ) -> Result<(), ClientError> {
        if id.is_some_and(|expected| status.request_id != expected)
            || status.request_id.is_empty()
            || status.request_id.len() > 256
            || status.target_id != edge.account_id
            || status.target_type != "AWS_ACCOUNT"
            || status.permission_set_arn != edge.permission_set_arn
            || status.principal_type != edge.principal_type
            || status.principal_id != edge.principal_id
        {
            return Err(ClientError::Response);
        }
        Ok(())
    }
    pub async fn submit(&self, edge: &Edge, grant: bool) -> Result<String, ClientError> {
        edge.validate()?;
        let body = WriteBody {
            instance_arn: &edge.instance_arn,
            target_type: "AWS_ACCOUNT",
            target_id: &edge.account_id,
            permission_set_arn: &edge.permission_set_arn,
            principal_type: &edge.principal_type,
            principal_id: &edge.principal_id,
        };
        let credentials = self
            .writer
            .as_ref()
            .ok_or(ClientError::CredentialsUnavailable)?;
        let value = self
            .call(
                credentials,
                if grant {
                    "CreateAccountAssignment"
                } else {
                    "DeleteAccountAssignment"
                },
                &body,
            )
            .await?;
        let response: OperationResponse =
            serde_json::from_value(value).map_err(|_| ClientError::Response)?;
        let status = if grant {
            response.creation
        } else {
            response.deletion
        }
        .ok_or(ClientError::Response)?;
        Self::validate_status(&status, edge, None)?;
        if !matches!(
            status.status.as_str(),
            "IN_PROGRESS" | "SUCCEEDED" | "FAILED"
        ) {
            return Err(ClientError::Response);
        }
        Ok(status.request_id)
    }
    pub async fn status(&self, edge: &Edge, grant: bool, id: &str) -> Result<Outcome, ClientError> {
        edge.validate()?;
        if id.is_empty() || id.len() > 256 || !id.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ClientError::InvalidInput);
        }
        let value = if grant {
            self.call(
                &self.reader,
                "DescribeAccountAssignmentCreationStatus",
                &CreationStatusBody {
                    instance_arn: &edge.instance_arn,
                    request_id: id,
                },
            )
            .await?
        } else {
            self.call(
                &self.reader,
                "DescribeAccountAssignmentDeletionStatus",
                &DeletionStatusBody {
                    instance_arn: &edge.instance_arn,
                    request_id: id,
                },
            )
            .await?
        };
        let response: OperationResponse =
            serde_json::from_value(value).map_err(|_| ClientError::Response)?;
        let status = if grant {
            response.creation
        } else {
            response.deletion
        }
        .ok_or(ClientError::Response)?;
        Self::validate_status(&status, edge, Some(id))?;
        match status.status.as_str() {
            "IN_PROGRESS" => Ok(Outcome::Pending {
                operation_id: status.request_id,
                edge: edge.clone(),
            }),
            "SUCCEEDED" => Ok(Outcome::Succeeded {
                operation_id: status.request_id,
                edge: edge.clone(),
            }),
            "FAILED" => Ok(Outcome::Failed {
                operation_id: status.request_id,
                edge: edge.clone(),
                reason: status
                    .failure_reason
                    .unwrap_or_else(|| "provider operation failed".into()),
            }),
            _ => Err(ClientError::Response),
        }
    }
}

#[derive(Serialize)]
struct ListBody<'a> {
    #[serde(rename = "InstanceArn")]
    instance_arn: &'a str,
    #[serde(rename = "AccountId")]
    account_id: &'a str,
    #[serde(rename = "PermissionSetArn")]
    permission_set_arn: &'a str,
    #[serde(rename = "NextToken", skip_serializing_if = "Option::is_none")]
    next_token: Option<&'a str>,
}
#[derive(Serialize)]
struct WriteBody<'a> {
    #[serde(rename = "InstanceArn")]
    instance_arn: &'a str,
    #[serde(rename = "TargetType")]
    target_type: &'a str,
    #[serde(rename = "TargetId")]
    target_id: &'a str,
    #[serde(rename = "PermissionSetArn")]
    permission_set_arn: &'a str,
    #[serde(rename = "PrincipalType")]
    principal_type: &'a str,
    #[serde(rename = "PrincipalId")]
    principal_id: &'a str,
}
#[derive(Serialize)]
struct CreationStatusBody<'a> {
    #[serde(rename = "InstanceArn")]
    instance_arn: &'a str,
    #[serde(rename = "AccountAssignmentCreationRequestId")]
    request_id: &'a str,
}
#[derive(Serialize)]
struct DeletionStatusBody<'a> {
    #[serde(rename = "InstanceArn")]
    instance_arn: &'a str,
    #[serde(rename = "AccountAssignmentDeletionRequestId")]
    request_id: &'a str,
}
fn valid_region(s: &str) -> bool {
    matches!(
        s,
        "us-east-1"
            | "us-east-2"
            | "us-west-1"
            | "us-west-2"
            | "af-south-1"
            | "ap-east-1"
            | "ap-northeast-1"
            | "ap-northeast-2"
            | "ap-northeast-3"
            | "ap-south-1"
            | "ap-south-2"
            | "ap-southeast-1"
            | "ap-southeast-2"
            | "ap-southeast-3"
            | "ap-southeast-4"
            | "ap-southeast-5"
            | "ap-southeast-7"
            | "ca-central-1"
            | "ca-west-1"
            | "eu-central-1"
            | "eu-central-2"
            | "eu-north-1"
            | "eu-south-1"
            | "eu-south-2"
            | "eu-west-1"
            | "eu-west-2"
            | "eu-west-3"
            | "il-central-1"
            | "me-central-1"
            | "me-south-1"
            | "mx-central-1"
            | "sa-east-1"
    )
}

#[cfg(test)]
pub(super) mod tests;
