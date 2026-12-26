//! Fake content and decoy "treasure" served to attackers.
//!
//! Everything in this module is synthetic. None of these credentials, tokens,
//! or secrets are real — they exist purely to waste an attacker's time and to
//! act as canaries: any use of these values in the wild proves the honeypot
//! was breached, because a legitimate system would never emit them.

use rand::Rng;

/// Character sets used to fabricate realistic-looking (but invalid) secrets.
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &[u8] = b"0123456789abcdef";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn rand_string(charset: &[u8], len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| charset[rng.gen_range(0..charset.len())] as char)
        .collect()
}

/// Fabricated AWS access key id (`AKIA...`).
pub fn fake_aws_access_key() -> String {
    format!("AKIA{}", rand_string(ALNUM, 16))
}

/// Fabricated AWS secret access key (base64-looking, 40 chars).
pub fn fake_aws_secret_key() -> String {
    rand_string(BASE64, 40)
}

/// Fabricated API token.
pub fn fake_api_token() -> String {
    format!("sk_live_{}", rand_string(ALNUM, 32))
}

/// Fabricated database credentials pair.
pub fn fake_db_creds() -> (String, String) {
    (
        format!("db_{}", rand_string(ALNUM, 8)),
        rand_string(ALNUM, 24),
    )
}

/// Fabricated session cookie.
pub fn fake_session_cookie() -> String {
    format!(
        "session={}.{}.{}",
        rand_string(BASE64, 16),
        rand_string(BASE64, 32),
        rand_string(HEX, 16)
    )
}

/// Fabricated JWT. Header/payload are valid base64 of fake JSON; signature is
/// random (and therefore cryptographically invalid).
pub fn fake_jwt() -> String {
    let b64 = |s: &str| {
        use base64_fragment::encode;
        encode(s.as_bytes())
    };
    let header = b64(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = b64(r#"{"sub":"admin","role":"superuser","iat":1700000000}"#);
    format!("{}.{}.{}", header, payload, rand_string(BASE64, 43).trim_end_matches('=').to_string())
}

/// A fake `/etc/shadow`-style dump. Hashed values are random hex; none hash to
/// a real password.
pub fn fake_shadow() -> String {
    let users = ["root", "admin", "deploy", "www-data", "postgres"];
    let mut out = String::from("# synthetic /etc/shadow — every hash is fabricated\n");
    for u in users {
        let salt = rand_string(HEX, 8);
        let hash = rand_string(HEX, 64);
        out.push_str(&format!("{}:$6${}${}:19000:0:99999:7:::\n", u, salt, hash));
    }
    out
}

/// A fake database dump (PostgreSQL `pg_dump` style).
pub fn fake_db_dump() -> String {
    let mut out = String::from("-- synthetic pg_dump — no real data\nCREATE TABLE users (id int, email text, password_hash text);\n");
    let names = ["alice", "bob", "carol", "mallory", "eve"];
    for (i, n) in names.iter().enumerate() {
        out.push_str(&format!(
            "INSERT INTO users VALUES ({}, '{}@decoy.local', '{}');\n",
            i + 1,
            n,
            rand_string(HEX, 64)
        ));
    }
    out
}

/// A fake `.env` file body.
pub fn fake_env_file() -> String {
    let (db_user, db_pass) = fake_db_creds();
    format!(
        "# synthetic .env — planted decoy\nAWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}\nAPI_TOKEN={}\nDB_HOST=10.0.0.{}\nDB_USER={}\nDB_PASSWORD={}\n",
        fake_aws_access_key(),
        fake_aws_secret_key(),
        fake_api_token(),
        rand::thread_rng().gen_range(2..254),
        db_user,
        db_pass
    )
}

/// HTML for a fake admin login page.
pub fn login_page(title: &str) -> String {
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>{title}</title>
<style>body{{font-family:system-ui;background:#0b0f14;color:#e6e6e6;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}}
form{{background:#151a21;padding:2.5rem;border-radius:10px;box-shadow:0 8px 30px #0008}}
input{{display:block;width:100%;margin:.6rem 0;padding:.6rem;border-radius:6px;border:1px solid #2a3340;background:#0b0f14;color:#e6e6e6}}
button{{background:#2563eb;color:#fff;border:0;padding:.7rem 1.2rem;border-radius:6px;cursor:pointer}}
h1{{font-size:1.3rem;margin-bottom:1rem}}</style></head><body>
<form method="post"><h1>{title}</h1><p style="color:#8b98a5;font-size:.85rem">Restricted area. Authorized personnel only.</p>
<input name="username" placeholder="username" autocomplete="off"><input name="password" type="password" placeholder="password">
<button type="submit">Sign in</button></form></body></html>"#
    )
}

/// A fake shell banner (SSH-like) shown to anyone who connects to the TCP lure.
pub fn ssh_banner() -> String {
    format!(
        "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n\nubuntu@decoy-{}:~$ ",
        rand_string(HEX, 6)
    )
}

/// Whether the given path should be tar-pitted more aggressively (login forms,
/// secret files, and other high-value lures).
pub fn is_sensitive(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        "/login", "/admin", "/wp-login.php", "/api/v1/login", "/auth", "/signin",
        "/.env", "/.git/config", "/config.php", "/server-status", "/phpmyadmin",
        "/.aws/credentials",
    ]
    .iter()
    .any(|lure| p == *lure || p.ends_with(lure))
}

/// Minimal standalone base64 encoder (url-safe not required) so we don't need an
/// extra dependency just for fake JWTs.
mod base64_fragment {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode(data: &[u8]) -> String {
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(TABLE[(n >> 18) as usize & 0x3f] as char);
            out.push(TABLE[(n >> 12) as usize & 0x3f] as char);
            out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 0x3f] as char } else { '=' });
            out.push(if chunk.len() > 2 { TABLE[n as usize & 0x3f] as char } else { '=' });
        }
        out
    }
}
