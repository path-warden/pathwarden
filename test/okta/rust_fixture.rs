use pw_test_support::TestResult;
use serde_json::Value;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, Command},
    time::{Duration, Instant},
};

pub struct Directory(Child);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
pub fn directory(dir: &Path) -> TestResult<(Directory, Value)> {
    directory_with_args(dir, &[])
}
pub fn directory_with_args(dir: &Path, args: &[&str]) -> TestResult<(Directory, Value)> {
    let mut child = Directory(
        Command::new("python3")
            .args(["-I", "-B"])
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../crates/okta-client/tests/fixture_server.py"),
            )
            .arg(dir)
            .args(args)
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if child.0.try_wait()?.is_some() {
            return Err("offline directory exited".into());
        }
        if dir.join("control.sock").exists() {
            return Ok((
                child,
                serde_json::from_slice(&std::fs::read(dir.join("metadata.json"))?)?,
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err("offline directory was not ready".into())
}
/// Private local control/observation plane; no bearer or provider HTTP route can reach it.
pub fn control(dir: &Path, method: &str, path: &str, input: &Value) -> TestResult<Value> {
    let body = if method == "GET" { Vec::new() } else { serde_json::to_vec(input)? };
    let mut socket = UnixStream::connect(dir.join("control.sock"))?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    write!(
        socket,
        "{method} {path} HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )?;
    socket.write_all(&body)?;
    let mut response = String::new();
    socket.read_to_string(&mut response)?;
    let (header, body) = response
        .split_once("\r\n\r\n")
        .ok_or("invalid fixture response")?;
    if !header.starts_with("HTTP/1.0 200 ") {
        return Err(format!("fixture control rejected {method} {path}").into());
    }
    Ok(serde_json::from_str(body)?)
}
