//! Per-IP attacker profiling and behavioural classification.
//!
//! Anglerfish doesn't just log — it tries to figure out *what kind* of
//! attacker it is dealing with, so a defender can prioritise the interesting
//! activity and ignore the noise.

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Behavioural profile for a single source address.
#[derive(Debug, Clone)]
pub struct Profile {
    pub requests: u32,
    pub unique_paths: HashSet<String>,
    pub login_attempts: u32,
    pub secret_probes: u32,
    pub last_seen: Instant,
}

impl Profile {
    fn new() -> Self {
        Self {
            requests: 0,
            unique_paths: HashSet::new(),
            login_attempts: 0,
            secret_probes: 0,
            last_seen: Instant::now(),
        }
    }

    pub fn idle_for(&self) -> Duration {
        self.last_seen.elapsed()
    }
}

/// A coarse, human-readable attacker classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Hitting login endpoints repeatedly with varied credentials.
    BruteForce,
    /// Probing for exposed secrets / misconfiguration files.
    SecretScanner,
    /// Large number of distinct paths — an automated crawler or vuln scanner.
    Scanner,
    /// Credential-stuffing / targeted attack: tries logins *and* grabs secrets.
    Targeted,
    /// Slow, varied, low-volume — likely a human or idle prober.
    Recon,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::BruteForce => "brute-force",
            Verdict::SecretScanner => "secret-scanner",
            Verdict::Scanner => "scanner",
            Verdict::Targeted => "targeted-attack",
            Verdict::Recon => "recon",
        }
    }
}

/// Tracks every source address and computes a verdict for each request.
#[derive(Default)]
pub struct Analyst {
    profiles: std::collections::HashMap<IpAddr, Profile>,
}

impl Analyst {
    /// Record an observation about a request and return the current verdict.
    pub fn observe(&mut self, ip: IpAddr, path: &str, is_login: bool, is_secret: bool) -> Verdict {
        let p = self.profiles.entry(ip).or_insert_with(Profile::new);
        p.requests += 1;
        p.unique_paths.insert(path.to_string());
        p.last_seen = Instant::now();
        if is_login {
            p.login_attempts += 1;
        }
        if is_secret {
            p.secret_probes += 1;
        }

        let verdict = classify(p);
        // Evict stale profiles so memory stays bounded on long runs.
        if p.requests > 500 || p.idle_for() > Duration::from_secs(3600) {
            self.profiles.remove(&ip);
        }
        verdict
    }

    pub fn active_count(&self) -> usize {
        self.profiles.len()
    }
}

fn classify(p: &Profile) -> Verdict {
    let targeted = p.login_attempts > 0 && p.secret_probes > 0;
    let heavy_login = p.login_attempts >= 10;
    let heavy_secret = p.secret_probes >= 5;
    let wide = p.unique_paths.len() >= 40;

    if targeted || (heavy_login && heavy_secret) {
        Verdict::Targeted
    } else if heavy_login {
        Verdict::BruteForce
    } else if heavy_secret {
        Verdict::SecretScanner
    } else if wide {
        Verdict::Scanner
    } else {
        Verdict::Recon
    }
}
