//! Durable state for opt-in Kubernetes workload bot enrollment.
use crate::write_private_file;
use pw_errs::{Error, Result};
use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_87};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const STATE_FILE: &str = "workload-enrollment.json";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadEnrollmentState {
    pub binding: String,
    pub join_token_file: String,
    pub issue_token_file: String,
    pub private_key_pem: String,
    pub csr_pem: String,
    pub instance_id: Option<String>,
    pub generation: Option<u64>,
    pub pod_uid: Option<String>,
    pub cert_pem: Option<String>,
    pub expires_at: Option<SystemTime>,
}

impl std::fmt::Debug for WorkloadEnrollmentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkloadEnrollmentState")
            .field("binding", &self.binding)
            .field("join_token_file", &self.join_token_file)
            .field("issue_token_file", &self.issue_token_file)
            .field("instance_id", &self.instance_id)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct WorkloadEnrollmentStore {
    path: PathBuf,
}

impl WorkloadEnrollmentStore {
    pub fn new(destination: impl AsRef<Path>) -> Self {
        Self {
            path: destination.as_ref().join(STATE_FILE),
        }
    }

    pub fn load(&self) -> Result<Option<WorkloadEnrollmentState>> {
        match std::fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|error| {
                Error::bad_parameter(format!("invalid workload enrollment state: {error}"))
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::unavailable(format!(
                "read workload enrollment state: {error}"
            ))),
        }
    }

    /// Load state or create and durably persist the caller-held ML-DSA key and CSR before a request.
    pub fn load_or_generate(
        &self,
        binding: &str,
        join_token_file: &str,
        issue_token_file: &str,
    ) -> Result<WorkloadEnrollmentState> {
        if binding.trim().is_empty()
            || join_token_file.trim().is_empty()
            || issue_token_file.trim().is_empty()
            || !Path::new(join_token_file).is_absolute()
            || !Path::new(issue_token_file).is_absolute()
            || join_token_file == issue_token_file
        {
            return Err(Error::bad_parameter(
                "workload enrollment requires distinct absolute token files and binding",
            ));
        }
        if let Some(state) = self.load()? {
            if state.binding != binding
                || state.join_token_file != join_token_file
                || state.issue_token_file != issue_token_file
            {
                return Err(Error::access_denied(
                    "workload enrollment state does not match configured binding",
                ));
            }
            return Ok(state);
        }
        let key = KeyPair::generate_for(&PKCS_ML_DSA_87)
            .map_err(|error| Error::internal(format!("generate workload key: {error}")))?;
        let csr = CertificateParams::default()
            .serialize_request(&key)
            .map_err(|error| Error::internal(format!("generate workload CSR: {error}")))?
            .pem()
            .map_err(|error| Error::internal(format!("encode workload CSR: {error}")))?;
        let state = WorkloadEnrollmentState {
            binding: binding.to_owned(),
            join_token_file: join_token_file.to_owned(),
            issue_token_file: issue_token_file.to_owned(),
            private_key_pem: key.serialize_pem(),
            csr_pem: csr,
            instance_id: None,
            generation: None,
            pod_uid: None,
            cert_pem: None,
            expires_at: None,
        };
        self.save(&state)?;
        Ok(state)
    }

    pub fn save(&self, state: &WorkloadEnrollmentState) -> Result<()> {
        let body = serde_json::to_vec(state).map_err(|error| {
            Error::internal(format!("encode workload enrollment state: {error}"))
        })?;
        write_private_file(&self.path, &body)
    }

    pub fn read_token(state: &WorkloadEnrollmentState, issue: bool) -> Result<String> {
        let path = if issue {
            &state.issue_token_file
        } else {
            &state.join_token_file
        };
        Self::read_projection(path)
    }

    /// Reopen projected-volume symlinks on each request so a kubelet rotation takes effect.
    pub fn read_projection(path: &str) -> Result<String> {
        const MAX: u64 = 32 * 1024;
        let mut token = String::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(MAX + 1).read_to_string(&mut token))
            .map_err(|error| Error::unavailable(format!("read workload projection: {error}")))?;
        if token.len() as u64 > MAX || token.trim().is_empty() {
            return Err(Error::unauthenticated(
                "empty or oversized workload projection",
            ));
        }
        Ok(token.trim().to_owned())
    }
}
