//! Parallel HTTP server for cfsolve.
//!
//! Each solve runs on its own thread, V8 isolate, cookie jar and identity. The server caps the
//! number of simultaneous solves with `CF_CONCURRENCY`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cfsolve::{solve, solve_many, Options, Outcome, TurnstileWidget, Verdict};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const MAX_BODY: usize = 1 << 20;
const MAX_JOBS: usize = 64;
const MAX_WAIT_SECONDS: f64 = 300.0;
const READ_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
struct SolveRequest {
  url: String,
  #[serde(default)]
  wait: Option<f64>,
  #[serde(default)]
  proxy: Option<String>,
  #[serde(default)]
  secondary_proxy: Option<String>,
  #[serde(default)]
  country: Option<String>,
  #[serde(default)]
  seed: Option<u64>,
  #[serde(default)]
  synthetic: bool,
  #[serde(default = "default_true")]
  clearance_only: bool,
  #[serde(default)]
  include_body: bool,
  #[serde(default)]
  turnstile: bool,
  #[serde(default)]
  sitekey: Option<String>,
  #[serde(default)]
  action: Option<String>,
  #[serde(default)]
  cdata: Option<String>,
}

#[derive(Deserialize)]
struct BatchRequest {
  jobs: Vec<SolveRequest>,
  #[serde(default)]
  concurrency: Option<usize>,
}

fn default_true() -> bool { true }

fn options(request: &SolveRequest) -> Options {
  let mut options = Options::new(request.url.clone());
  if let Some(wait) = request.wait {
    options.wait = Duration::from_secs_f64(wait.clamp(1.0, MAX_WAIT_SECONDS));
  }
  options.proxy = request.proxy.clone();
  options.secondary_proxy = request.secondary_proxy.clone();
  options.country = request.country.clone();
  options.seed = request.seed;
  options.synthetic = request.synthetic;
  options.stop_at_clearance = request.clearance_only;
  if let Some(sitekey) = &request.sitekey {
    let mut widget = TurnstileWidget::new(sitekey.clone());
    if let Some(action) = &request.action {
      widget = widget.with_action(action.clone());
    }
    if let Some(cdata) = &request.cdata {
      widget = widget.with_cdata(cdata.clone());
    }
    options.turnstile = true;
    options.widget = Some(widget);
  } else if request.turnstile {
    options.turnstile = true;
  }
  options
}

fn verdict(verdict: Verdict) -> &'static str {
  match verdict {
    Verdict::Unchallenged => "unchallenged",
    Verdict::Passed => "passed",
    Verdict::Escalated => "escalated",
    Verdict::Blocked => "blocked",
    Verdict::Failed => "failed",
    Verdict::NotCleared => "not_cleared",
  }
}

fn outcome_json(outcome: &Outcome, include_body: bool) -> Value {
  let clearance = &outcome.clearance;
  let fingerprint = &outcome.fingerprint;
  let mut value = json!({
    "ok": true,
    "cleared": outcome.cleared,
    "status": outcome.status,
    "protocol": outcome.protocol,
    "verdict": verdict(outcome.verdict),
    "elapsed_ms": (outcome.elapsed.as_secs_f64() * 1000.0).round() as u64,
    "url": clearance.url,
    "host": clearance.host,
    "cookies": clearance.cookies.iter().map(|(name, value)| json!({"name": name, "value": value})).collect::<Vec<_>>(),
    "cookie_header": clearance.cookie_header(),
    "headers": clearance.headers.iter().map(|(name, value)| json!([name, value])).collect::<Vec<_>>(),
    "user_agent": clearance.user_agent,
    "exit": outcome.exit.as_ref().map(|exit| json!({"address": exit.address, "country": exit.country, "colo": exit.colo})),
    "fingerprint": {
      "machine": fingerprint.machine,
      "platform": fingerprint.platform,
      "chrome": fingerprint.chrome,
      "gpu": fingerprint.gpu,
      "cores": fingerprint.cores,
      "memory_gb": fingerprint.memory,
      "screen": {"width": fingerprint.screen.0, "height": fingerprint.screen.1},
      "device_pixel_ratio": fingerprint.device_pixel_ratio,
      "tls": fingerprint.tls,
    },
    "script_errors": outcome.script_errors.len(),
    "turnstile": outcome.turnstile,
  });
  if include_body {
    value["body"] = json!(outcome.body);
    value["response_headers"] = json!(outcome.response_headers);
  }
  value
}

fn error_json(error: impl std::fmt::Display) -> Value {
  json!({"ok": false, "error": error.to_string()})
}

async fn read_request(stream: &mut TcpStream) -> std::io::Result<(String, String, String)> {
  let mut buffer = Vec::with_capacity(8192);
  let header_end;
  loop {
    let mut chunk = [0u8; 4096];
    let read = stream.read(&mut chunk).await?;
    if read == 0 {
      return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "empty request"));
    }
    buffer.extend_from_slice(&chunk[..read]);
    if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
      header_end = index;
      break;
    }
    if buffer.len() > MAX_BODY {
      return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "request too large"));
    }
  }
  let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
  let mut lines = head.split("\r\n");
  let request_line = lines.next().unwrap_or_default();
  let mut parts = request_line.split_whitespace();
  let method = parts.next().unwrap_or_default().to_string();
  let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/").to_string();
  let content_length = lines
    .filter_map(|line| line.split_once(':'))
    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
    .and_then(|(_, value)| value.trim().parse::<usize>().ok())
    .unwrap_or(0);
  if content_length > MAX_BODY {
    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "request body too large"));
  }
  let mut body = buffer[header_end + 4..].to_vec();
  while body.len() < content_length {
    let mut chunk = vec![0u8; (content_length - body.len()).min(8192)];
    let read = stream.read(&mut chunk).await?;
    if read == 0 {
      break;
    }
    body.extend_from_slice(&chunk[..read]);
  }
  body.truncate(content_length);
  Ok((method, path, String::from_utf8_lossy(&body).to_string()))
}

async fn respond(stream: &mut TcpStream, status: u16, value: &Value) -> std::io::Result<()> {
  let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
  let reason = match status {
    200 => "OK",
    400 => "Bad Request",
    404 => "Not Found",
    405 => "Method Not Allowed",
    429 => "Too Many Requests",
    500 => "Internal Server Error",
    _ => "Error",
  };
  let head = format!(
    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
    body.len()
  );
  stream.write_all(head.as_bytes()).await?;
  stream.write_all(&body).await?;
  stream.shutdown().await
}

async fn handle(mut stream: TcpStream, permits: Arc<Semaphore>) {
  let request = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await {
    Ok(Ok(request)) => request,
    Ok(Err(error)) => {
      let _ = respond(&mut stream, 400, &error_json(error)).await;
      return;
    }
    Err(_) => {
      let _ = respond(&mut stream, 400, &error_json("request read timed out")).await;
      return;
    }
  };
  let (method, path, body) = request;
  if method == "GET" && path == "/health" {
    let _ = respond(&mut stream, 200, &json!({"ok": true, "solver": "cfsolve-v8"})).await;
    return;
  }
  if method != "POST" {
    let _ = respond(&mut stream, 405, &error_json("use POST /solve or POST /solve-many")).await;
    return;
  }
  if path != "/solve" && path != "/solve-many" {
    let _ = respond(&mut stream, 404, &error_json("unknown endpoint")).await;
    return;
  }
  let result = if path == "/solve" {
    let permit = match permits.clone().try_acquire_owned() {
      Ok(permit) => permit,
      Err(_) => {
        let _ = respond(&mut stream, 429, &error_json("solve concurrency limit reached")).await;
        return;
      }
    };
    match serde_json::from_str::<SolveRequest>(&body) {
      Ok(request) => {
        let include_body = request.include_body;
        let options = options(&request);
        tokio::task::spawn_blocking(move || {
          let _permit = permit;
          solve(&options).map(|outcome| outcome_json(&outcome, include_body)).map_err(error_json)
        })
        .await
        .unwrap_or_else(|error| Err(error_json(error)))
      }
      Err(error) => Err(error_json(error)),
    }
  } else {
    match serde_json::from_str::<BatchRequest>(&body) {
      Ok(request) if request.jobs.is_empty() => Ok(json!({"ok": true, "results": []})),
      Ok(request) if request.jobs.len() > MAX_JOBS => Err(error_json(format!("too many jobs (max {MAX_JOBS})"))),
      Ok(request) => {
        let wanted = request.concurrency.unwrap_or_else(|| request.jobs.len().min(4)).max(1).min(request.jobs.len());
        let mut batch = Vec::with_capacity(wanted);
        while batch.len() < wanted {
          match permits.clone().try_acquire_owned() {
            Ok(permit) => batch.push(permit),
            Err(_) => break,
          }
        }
        if batch.is_empty() {
          let _ = respond(&mut stream, 429, &error_json("solve concurrency limit reached")).await;
          return;
        }
        let concurrency = batch.len();
        let jobs = request.jobs.iter().map(options).collect::<Vec<_>>();
        let bodies = request.jobs.iter().map(|job| job.include_body).collect::<Vec<_>>();
        tokio::task::spawn_blocking(move || {
          let _batch = batch;
          let results = solve_many(jobs, concurrency);
          let values = results
            .into_iter()
            .zip(bodies)
            .map(|(result, include_body)| match result {
              Ok(outcome) => outcome_json(&outcome, include_body),
              Err(error) => error_json(error),
            })
            .collect::<Vec<_>>();
          Ok(json!({"ok": true, "results": values}))
        })
        .await
        .unwrap_or_else(|error| Err(error_json(error)))
      }
      Err(error) => Err(error_json(error)),
    }
  };
  let response = match result {
    Ok(value) => value,
    Err(value) => value,
  };
  let status = if response.get("ok").and_then(Value::as_bool) == Some(false) { 500 } else { 200 };
  let _ = respond(&mut stream, status, &response).await;
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let address: SocketAddr = std::env::var("CF_LISTEN")
    .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
    .parse()?;
  let concurrency = std::env::var("CF_CONCURRENCY")
    .ok()
    .and_then(|value| value.parse::<usize>().ok())
    .unwrap_or_else(|| std::thread::available_parallelism().map(|value| value.get()).unwrap_or(2));
  let permits = Arc::new(Semaphore::new(concurrency.max(1)));
  let listener = TcpListener::bind(address).await?;
  eprintln!("cfsolve server listening on {address} concurrency={concurrency}");
  loop {
    let (stream, _) = listener.accept().await?;
    let permits = permits.clone();
    tokio::spawn(async move { handle(stream, permits).await });
  }
}
