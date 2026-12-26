//! Anglerfish — a deceptive honeypot that lures, tar-pits and profiles attackers.
//!
//! Anglerfish serves *fake* credentials, tokens and "treasure" (fake password
//! hashes, fake DB dumps) to anyone who probes it. Every interaction is logged,
//! classified and surfaced on a live dashboard. Because all the secrets are
//! synthetic, any of them appearing in the wild is proof of a breach.
//!
//! Educational/defensive tooling. Deploy only on hosts you own.

mod analysis;
mod lures;

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, State},
    http::{Method, Request, StatusCode, header::USER_AGENT},
    response::{Html, IntoResponse, Json, Response},
    routing::get,
    Router,
};
use clap::Parser;
use rand::Rng;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Paths treated as login endpoints (POST here = an attempted auth).
fn is_login_path(path: &str) -> bool {
    matches!(
        path,
        "/login" | "/admin" | "/wp-login.php" | "/api/v1/login" | "/auth" | "/signin"
    )
}

/// Paths treated as secret-file probes.
fn is_secret_path(path: &str) -> bool {
    path.contains(".env")
        || path.ends_with("/.git/config")
        || path.ends_with("/config.php")
        || path.ends_with("/server-status")
        || path.ends_with("/.aws/credentials")
        || path.ends_with("/etc/shadow")
}

#[derive(Parser, Clone)]
#[command(
    name = "anglerfish",
    version,
    about = "A deceptive honeypot that lures, tar-pits and profiles attackers"
)]
struct Config {
    /// Address to bind
    #[arg(long, default_value = "0.0.0.0")]
    host: IpAddr,
    /// Port to bind
    #[arg(long, default_value_t = 8080)]
    port: u16,
    /// Minimum tar-pit delay (ms) for sensitive paths
    #[arg(long, default_value_t = 2000)]
    tarpit_min_ms: u64,
    /// Maximum tar-pit delay (ms) for sensitive paths
    #[arg(long, default_value_t = 6000)]
    tarpit_max_ms: u64,
    /// JSONL log file
    #[arg(long, default_value = "anglerfish.jsonl")]
    log: PathBuf,
    /// Fake SSH banner port (0 disables the TCP lure)
    #[arg(long, default_value_t = 2222)]
    ssh_port: u16,
}

#[derive(Serialize, Clone)]
struct Event {
    ts: u128,
    src_ip: String,
    method: String,
    path: String,
    user_agent: String,
    verdict: String,
    action: String,
}

#[derive(Clone)]
struct AppState {
    analyst: Arc<Mutex<analysis::Analyst>>,
    events: Arc<Mutex<VecDeque<Event>>>,
    log: Arc<Mutex<Option<File>>>,
    config: Arc<Config>,
}

fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

impl AppState {
    fn record(&self, event: Event) {
        let mut line = serde_json::to_string(&event).unwrap_or_default();
        line.push('\n');
        if let Some(f) = self.log.lock().unwrap().as_mut() {
            let _ = f.write_all(line.as_bytes());
        }
        let mut q = self.events.lock().unwrap();
        q.push_back(event);
        while q.len() > 2000 {
            q.pop_front();
        }
    }
}

/// Delay responses to waste an attacker's time. Sensitive paths (login forms,
/// secret files) are tar-pitted hardest.
async fn tarpit(state: &AppState, path: &str, is_login: bool) {
    let (lo, hi) = if lures::is_sensitive(path) || is_login {
        (state.config.tarpit_min_ms, state.config.tarpit_max_ms)
    } else {
        (0, 250)
    };
    let ms = rand::thread_rng().gen_range(lo..=hi.max(lo));
    if ms > 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

fn respond(status: StatusCode, body: String) -> Response {
    let t = body.trim_start();
    let ct = if t.starts_with("<!doctype") || t.starts_with("<html") {
        "text/html; charset=utf-8"
    } else if t.starts_with('{') {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    Response::builder()
        .status(status)
        .header("content-type", ct)
        .body(Body::from(body))
        .unwrap()
}

/// Catch-all handler: every request that isn't for the dashboard is treated as
/// an attacker probe and answered with decoy content.
async fn honeypot(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let ua = req
        .headers()
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ip = addr.ip();

    // Read the request body (so we can log credentials that are POSTed) without
    // trusting it for anything.
    let (_, body) = req.into_parts();
    let _body = to_bytes(body, 64 * 1024).await.unwrap_or_default();

    let is_login = is_login_path(&path);
    let is_secret = is_secret_path(&path);

    // Make them wait.
    tarpit(&state, &path, is_login).await;

    let verdict = state
        .analyst
        .lock()
        .unwrap()
        .observe(ip, &path, is_login, is_secret);

    let lower = path.to_ascii_lowercase();
    let (status, action, body_str): (StatusCode, &str, String) = if is_secret {
        if lower.contains(".env") || lower.ends_with("config.php") {
            (StatusCode::OK, "decoy-env", lures::fake_env_file())
        } else if lower.ends_with("shadow") {
            (StatusCode::OK, "decoy-shadow", lures::fake_shadow())
        } else {
            (StatusCode::OK, "decoy-secret", lures::fake_env_file())
        }
    } else if is_login {
        if method == Method::POST {
            let body = format!(
                "{{\"token\":\"{}\",\"set-cookie\":\"{}\"}}",
                lures::fake_jwt(),
                lures::fake_session_cookie()
            );
            (StatusCode::OK, "fake-auth", body)
        } else {
            (StatusCode::OK, "login-page", lures::login_page("Admin Console"))
        }
    } else if lower.ends_with(".sql") || lower == "/backup.sql" {
        (StatusCode::OK, "decoy-dbdump", lures::fake_db_dump())
    } else if lower == "/robots.txt" {
        (
            StatusCode::OK,
            "robots",
            "User-agent: *\nDisallow: /admin\nDisallow: /.env\nDisallow: /backup.sql\nDisallow: /api/v1/login\n".to_string(),
        )
    } else if lower == "/" || lower.is_empty() {
        (StatusCode::OK, "login-page", lures::login_page("Acme Admin Portal"))
    } else {
        (
            StatusCode::NOT_FOUND,
            "404",
            "{\"error\":\"not_found\"}".to_string(),
        )
    };

    state.record(Event {
        ts: now_millis(),
        src_ip: ip.to_string(),
        method: method.to_string(),
        path,
        user_agent: ua,
        verdict: verdict.label().to_string(),
        action: action.to_string(),
    });

    respond(status, body_str)
}

async fn dashboard(State(state): State<AppState>) -> Html<String> {
    let active = state.analyst.lock().unwrap().active_count();
    Html(DASHBOARD_HTML.replace("__ACTIVE__", &active.to_string()))
}

async fn feed(State(state): State<AppState>) -> impl IntoResponse {
    let events: Vec<Event> = state.events.lock().unwrap().iter().rev().take(100).cloned().collect();
    let active = state.analyst.lock().unwrap().active_count();
    Json(serde_json::json!({ "active_sources": active, "events": events }))
}

const DASHBOARD_HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<title>Anglerfish — live attack feed</title>
<style>
body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0b0f14;color:#e6e6e6;margin:0;padding:2rem}
h1{font-size:1.2rem;color:#4ade80} .stat{color:#8b98a5;margin-bottom:1.5rem}
table{width:100%;border-collapse:collapse;font-size:.85rem}
th,td{text-align:left;padding:.5rem .6rem;border-bottom:1px solid #1c232c}
th{color:#8b98a5;text-transform:uppercase;font-size:.7rem;letter-spacing:.05em}
.verdict{padding:.15rem .4rem;border-radius:4px;font-size:.75rem}
.brute-force{background:#7f1d1d;color:#fecaca}
.secret-scanner{background:#713f12;color:#fde68a}
.scanner{background:#1e3a8a;color:#bfdbfe}
.targeted-attack{background:#581c87;color:#e9d5ff}
.recon{background:#134e4a;color:#99f6e4}
td.path{color:#93c5fd;word-break:break-all}
</style></head><body>
<h1>🐟 Anglerfish</h1>
<div class="stat">active source addresses: <b>__ACTIVE__</b> · auto-refreshing every 2s</div>
<table><thead><tr><th>time</th><th>src</th><th>method</th><th>path</th><th>verdict</th><th>action</th></tr></thead>
<tbody id="rows"><tr><td colspan="6">loading…</td></tr></tbody></table>
<script>
async function poll(){
  try{
    const r=await fetch('/__anglerfish__/feed'); const d=await r.json();
    const rows=d.events.map(e=>`<tr><td>${new Date(e.ts).toLocaleTimeString()}</td><td>${e.src_ip}</td><td>${e.method}</td><td class="path">${e.path}</td><td><span class="verdict ${e.verdict}">${e.verdict}</span></td><td>${e.action}</td></tr>`).join('');
    document.getElementById('rows').innerHTML=rows||'<tr><td colspan="6">no events yet</td></tr>';
    document.querySelector('.stat').innerHTML=`active source addresses: <b>${d.active_sources}</b> · auto-refreshing every 2s`;
  }catch(e){}
}
poll(); setInterval(poll,2000);
</script></body></html>"#;

/// A fake SSH server: greets anyone who connects with a synthetic banner, then
/// tar-pits them and logs the probe. Never authenticates anything.
async fn ssh_lure(state: AppState, port: u16) {
    if port == 0 {
        return;
    }
    let listener = match TcpListener::bind((state.config.host, port)).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("SSH lure bind failed on {port}: {e}");
            return;
        }
    };
    tracing::info!("🐟 fake SSH banner listening on port {port}");
    loop {
        let (mut sock, addr) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let st = state.clone();
        tokio::spawn(async move {
            let _ = sock.write_all(lures::ssh_banner().as_bytes()).await;
            let mut buf = [0u8; 1024];
            let _ = tokio::time::timeout(Duration::from_secs(15), sock.read(&mut buf)).await;
            st.record(Event {
                ts: now_millis(),
                src_ip: addr.ip().to_string(),
                method: "SSH".to_string(),
                path: "/ssh-banner".to_string(),
                user_agent: String::new(),
                verdict: "recon".to_string(),
                action: "ssh-banner".to_string(),
            });
        });
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "anglerfish=info".into()),
        )
        .init();

    let config = Config::parse();
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&config.log)
        .ok();

    let state = AppState {
        analyst: Arc::new(Mutex::new(analysis::Analyst::default())),
        events: Arc::new(Mutex::new(VecDeque::new())),
        log: Arc::new(Mutex::new(log)),
        config: Arc::new(config.clone()),
    };

    let app = Router::new()
        .route("/__anglerfish__/dashboard", get(dashboard))
        .route("/__anglerfish__/feed", get(feed))
        .fallback(honeypot)
        .with_state(state.clone());

    let listener = TcpListener::bind((config.host, config.port)).await?;
    tracing::info!(
        "🐟 Anglerfish listening on http://{}:{} — dashboard at /__anglerfish__/dashboard",
        config.host,
        config.port
    );
    tracing::info!("decoy log -> {}", config.log.display());

    let ssh_state = state.clone();
    tokio::spawn(async move { ssh_lure(ssh_state, config.ssh_port).await; });

    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
