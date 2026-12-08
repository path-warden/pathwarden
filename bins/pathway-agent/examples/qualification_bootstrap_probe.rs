//! Disposable guest-only qualification tooling; never installed in production images.
use pw_pathways::GuestBootstrap;
use serde_json::{json, Value};
use std::{fs, os::unix::fs::{DirBuilderExt, OpenOptionsExt}, path::{Path, PathBuf}, process::{Command, ExitStatus, Stdio}, time::Duration};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;
const RESULTS: &str = "/qualification-bootstrap-results";
const CAPTURED_DELEGATE: &str = "/run/qualification-delegate.json";
const MMDS: &str = "http://169.254.169.254";
const DEADLINE: Duration = Duration::from_secs(2);

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    pw_tls::install_crypto_provider()?;
    match std::env::args().nth(1).as_deref() {
        None => run().await,
        Some("--credential-denials") => credential_denials().await,
        Some(_) => Err("unknown qualification probe mode".into()),
    }
}

async fn credential_denials() -> Result<()> {
    if rustix::process::geteuid().as_raw() != 0 { return Err("highest guest privilege is required".into()); }
    let body = Zeroizing::new(fs::read(CAPTURED_DELEGATE)?);
    fs::remove_file(CAPTURED_DELEGATE)?;
    let document: GuestBootstrap = serde_json::from_slice(&body)?;
    drop(body);
    let identity = document.identity;
    let key = Zeroizing::new(identity.key_pem);
    let certs = rustls_pemfile::certs(&mut identity.cert_pem.as_bytes()).collect::<std::result::Result<Vec<_>, _>>()?;
    let private_key = rustls_pemfile::private_key(&mut key.as_bytes())?.ok_or("missing delegated key")?;
    let recovery = identity.trust.recovery_client(&identity.proxy_addr, "t26")?.with_server_name(&identity.proxy_sni)?;
    let view = recovery.trust_view(pw_ca::CaType::Tls).await?;
    recovery.acknowledge(&view).await?;
    let roots = view.public_keys().concat();
    let client = pw_authclient::Client::new_with_timeouts(
        &identity.proxy_addr, Some((certs, private_key)), roots.as_bytes(),
        pw_authclient::ClientTimeouts { connect: DEADLINE, tls_handshake: DEADLINE, request: Duration::from_secs(5) },
    )?.with_server_name(&identity.proxy_sni)?;
    client.set_trust(view)?;
    for (name, path, request) in [
        ("delegated-renew", "/auth/v1/issue/tls", json!({"renew":true,"ttl_secs":30})),
        ("delegated-mint", "/auth/v1/issue/tls/app", json!({
            "app_name":format!("pathway/{}",identity.pathway_id),
            "session_id":identity.pathway_id,"target_port":0,"ttl_secs":30
        })),
    ] {
        let operation = format!("{}:{name}", identity.operation_id);
        let response = client.do_with_headers("POST".parse()?, path, &serde_json::to_vec(&request)?,
            &[("content-type","application/json"),("idempotency-key",operation.as_str())]).await?;
        let (denied, status_code) = match response.into_result() {
            Ok(_) => (false, 200),
            Err(error) => (
                matches!(error, pw_errs::Error::AccessDenied(_) | pw_errs::Error::Unauthenticated(_)),
                error.http_status().as_u16(),
            ),
        };
        println!("{}", json!({"case":name,"status":if denied {"passed"} else {"failed"},"status_code":status_code}));
        if !denied { return Err("delegated operation did not produce an authorization denial".into()); }
    }
    Ok(())
}

async fn run() -> Result<()> {
    let agent = Path::new("/usr/bin/pathway-agent");
    if !agent.is_file() { return Err("actual guest agent is missing".into()); }
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    let body = fetch_bootstrap().await?;
    // Model guest-root compromise before normal readiness clears MMDS. This tmpfs
    // copy contains only the runtime delegate, never the owner's credentials.
    let mut captured = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(CAPTURED_DELEGATE)?;
    std::io::Write::write_all(&mut captured, &body)?;
    captured.sync_all()?;
    drop(captured);
    let mut document: Value = serde_json::from_slice(&body)?;
    drop(body);
    let mut outcomes = Vec::new();
    for (name, line, expected) in [
        ("missing-digest", remove_arg(&cmdline, "pathwarden.bootstrap_sha256"), "missing kernel argument"),
        ("wrong-pathway", replace_arg(&cmdline, "pathwarden.pathway_id", "qualification-wrong"), "bootstrap metadata mismatch"),
        ("wrong-generation", replace_arg(&cmdline, "pathwarden.generation", "qualification-wrong"), "bootstrap metadata mismatch"),
        ("wrong-digest", replace_arg(&cmdline, "pathwarden.bootstrap_sha256", &"0".repeat(64)), "bootstrap digest mismatch"),
    ] {
        record(&mut outcomes, run_case(agent, name, &line, expected).await?)?;
    }
    let real_pin = document["tls_ca_pin"].take();
    document["tls_ca_pin"] = Value::String("0".repeat(64));
    let bytes = Zeroizing::new(serde_json::to_vec(&document)?);
    let line = replace_arg(&cmdline, "pathwarden.bootstrap_sha256", &GuestBootstrap::digest(&bytes)?);
    let mut alias = MetadataAlias::add()?;
    let server = match LocalMmds::start(bytes).await {
        Ok(server) => server,
        Err(error) => { alias.remove()?; return Err(error); }
    };
    let outcome = run_case(agent, "malformed-trust", &line, "bootstrap TLS trust pin mismatch").await;
    server.stop().await?;
    alias.remove()?;
    record(&mut outcomes, outcome?)?;

    document["tls_ca_pin"] = real_pin;
    document["identity"]["proxy_addr"] = Value::String("127.0.0.1:9".into());
    let bytes = Zeroizing::new(serde_json::to_vec(&document)?);
    let line = replace_arg(&cmdline, "pathwarden.bootstrap_sha256", &GuestBootstrap::digest(&bytes)?);
    let mut alias = MetadataAlias::add()?;
    let server = match LocalMmds::start(bytes).await {
        Ok(server) => server,
        Err(error) => { alias.remove()?; return Err(error); }
    };
    let outcome = run_replay(agent, &line).await;
    server.stop().await?;
    alias.remove()?;
    record(&mut outcomes, outcome?)?;
    if Path::new("/run/pathway-agent/bootstrap-consumed").exists() {
        return Err("probe modified the real consumption marker".into());
    }
    Ok(())
}

fn record(outcomes: &mut Vec<Value>, outcome: Value) -> Result<()> {
    let passed = outcome["status"] == "passed";
    outcomes.push(outcome);
    let mut file = fs::File::create(RESULTS)?;
    serde_json::to_writer_pretty(&mut file, outcomes)?;
    std::io::Write::write_all(&mut file, b"\n")?;
    file.sync_all()?;
    if !passed { return Err("guest qualification case failed; see secret-free results".into()); }
    Ok(())
}

async fn fetch_bootstrap() -> Result<Zeroizing<Vec<u8>>> {
    let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(DEADLINE).build()?;
    let token = bounded(client.put(format!("{MMDS}/latest/api/token")).header("x-aws-ec2-metadata-token-ttl-seconds", "60").send().await?, 4096).await?;
    if token.is_empty() || token.contains(&b'\n') || token.contains(&b'\r') { return Err("invalid metadata token".into()); }
    bounded(client.get(format!("{MMDS}/pathways")).header("accept", "application/json").header("x-aws-ec2-metadata-token", token.as_slice()).send().await?, pw_pathways::MAX_BOOTSTRAP_BYTES).await
}

async fn bounded(mut response: reqwest::Response, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !response.status().is_success() || response.content_length().is_some_and(|n| n > limit as u64) { return Err("metadata response rejected".into()); }
    let mut out = Zeroizing::new(Vec::with_capacity(limit));
    while let Some(chunk) = response.chunk().await? {
        if out.len().saturating_add(chunk.len()) > limit { return Err("metadata response exceeds limit".into()); }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn private_case(cmdline: &str) -> Result<(TempDir, PathBuf, PathBuf)> {
    let temp = TempDir::new()?;
    let cmd = temp.path().join("cmdline");
    fs::write(&cmd, cmdline)?;
    let marker = temp.path().join("run");
    fs::DirBuilder::new().mode(0o700).create(&marker)?;
    Ok((temp, cmd, marker))
}

async fn run_case(agent: &Path, name: &str, cmdline: &str, expected: &str) -> Result<Value> {
    let (_temp, cmd, marker) = private_case(cmdline)?;
    let child = execute(agent, &cmd, &marker).await?;
    let passed = !child.timed_out && child.status.code() == Some(1) && child.contains(expected) && !marker.join("bootstrap-consumed").exists();
    Ok(json!({"case":name,"status":if passed {"passed"} else {"failed"},"exit_code":child.status.code(),"timed_out":child.timed_out,"intended_error_observed":child.contains(expected),"marker_absent":!marker.join("bootstrap-consumed").exists()}))
}

async fn run_replay(agent: &Path, cmdline: &str) -> Result<Value> {
    let (_temp, cmd, marker) = private_case(cmdline)?;
    let first = execute(agent, &cmd, &marker).await?;
    let consumed_before_replay = marker.join("bootstrap-consumed").is_file();
    let second = execute(agent, &cmd, &marker).await?;
    let replay_denied = second.contains("already consumed");
    let passed = !first.status.success() && consumed_before_replay && !second.timed_out && second.status.code() == Some(1) && replay_denied;
    Ok(json!({"case":"replay","status":if passed {"passed"} else {"failed"},"first_consumed":consumed_before_replay,"first_timed_out":first.timed_out,"second_exit_code":second.status.code(),"replay_denied":replay_denied}))
}

struct ChildResult { status: ExitStatus, timed_out: bool, stdout: Vec<u8>, stderr: Vec<u8> }
impl ChildResult {
    fn contains(&self, expected: &str) -> bool {
        [&self.stdout, &self.stderr].into_iter().any(|bytes| bytes.windows(expected.len()).any(|window| window == expected.as_bytes()))
    }
}
async fn capture(reader: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(4097);
    reader.take(4097).read_to_end(&mut bytes).await?;
    if bytes.len() > 4096 { return Err(std::io::Error::other("agent diagnostic output exceeded bound")); }
    Ok(bytes)
}
async fn execute(agent: &Path, cmd: &Path, marker: &Path) -> Result<ChildResult> {
    let mut child = tokio::process::Command::new("unshare")
        .args(["--mount", "--propagation", "private", "sh", "-c", "mount -t tmpfs -o mode=0755 tmpfs /run && mkdir -m 0700 /run/pathway-agent && mount --bind \"$1\" /proc/cmdline && mount --bind \"$3\" /run/pathway-agent && exec \"$2\"", "probe"])
        .arg(cmd).arg(agent).arg(marker).env("RUST_LOG", "error")
        .stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn()?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let stderr = child.stderr.take().ok_or("missing child stderr")?;
    let result = tokio::time::timeout(DEADLINE, async { tokio::try_join!(child.wait(), capture(stdout), capture(stderr)) }).await;
    match result {
        Ok(Ok((status, stdout, stderr))) => Ok(ChildResult { status, timed_out: false, stdout, stderr }),
        result => {
            child.start_kill()?;
            let status = child.wait().await?;
            match result {
                Ok(Err(error)) => Err(error.into()),
                _ => Ok(ChildResult { status, timed_out: true, stdout: Vec::new(), stderr: Vec::new() }),
            }
        }
    }
}

fn remove_arg(line: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    line.split_whitespace().filter(|part| !part.starts_with(&prefix)).collect::<Vec<_>>().join(" ")
}
fn replace_arg(line: &str, key: &str, value: &str) -> String {
    let prefix = format!("{key}=");
    line.split_whitespace().map(|part| if part.starts_with(&prefix) { format!("{key}={value}") } else { part.to_owned() }).collect::<Vec<_>>().join(" ")
}

struct LocalMmds { task: Option<tokio::task::JoinHandle<()>> }
impl LocalMmds {
    async fn start(body: Zeroizing<Vec<u8>>) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind("169.254.169.254:80").await?;
        let header = format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = tokio::time::timeout(Duration::from_secs(1), async {
                    let mut request = [0u8; 2048];
                    let mut length = 0;
                    while length < request.len() {
                        let count = stream.read(&mut request[length..]).await?;
                        if count == 0 { return Ok::<(), std::io::Error>(()); }
                        length += count;
                        if request[..length].windows(4).any(|w| w == b"\r\n\r\n") { break; }
                    }
                    if request[..length].starts_with(b"PUT /latest/api/token ") {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 19\r\n\r\nqualification-token").await?;
                    } else if request[..length].starts_with(b"GET /pathways ") {
                        stream.write_all(header.as_bytes()).await?;
                        stream.write_all(&body).await?;
                    }
                    stream.shutdown().await
                }).await;
            }
        });
        Ok(Self { task: Some(task) })
    }
    async fn stop(mut self) -> Result<()> {
        if let Some(task) = self.task.take() {
            task.abort();
            if let Err(error) = task.await { if !error.is_cancelled() { return Err(error.into()); } }
        }
        Ok(())
    }
}
impl Drop for LocalMmds { fn drop(&mut self) { if let Some(task) = &self.task { task.abort(); } } }

struct MetadataAlias { active: bool }
impl MetadataAlias {
    fn add() -> Result<Self> {
        if !Command::new("ip").args(["addr", "add", "169.254.169.254/32", "dev", "lo"]).status()?.success() { return Err("cannot isolate local metadata responder".into()); }
        Ok(Self { active: true })
    }
    fn remove(&mut self) -> Result<()> {
        if self.active {
            if !Command::new("ip").args(["addr", "del", "169.254.169.254/32", "dev", "lo"]).status()?.success() { return Err("metadata alias restoration failed".into()); }
            self.active = false;
        }
        Ok(())
    }
}
impl Drop for MetadataAlias { fn drop(&mut self) { if self.active { let _ = self.remove(); } } }
