# 🐟 Anglerfish

> A deceptive honeypot that **lures, tar-pits and profiles** attackers in real time.

Anglerfish is a web honeypot that fights back. It serves *fake* credentials, API
tokens, JWTs, password hashes and database dumps to anyone who probes it. Every
interaction is logged, classified by attacker behaviour, and shown on a live
dashboard. Because every secret it emits is synthetic, any of them turning up in
the wild is **proof the honeypot was breached** — a canary on a whole network.

## Why it's "bizarre"

Most honeypots just sit there and log. Anglerfish:

- **Deploys decoys** — fake `.env` files, fake `/etc/shadow`, fake SQL dumps, fake AWS keys.
- **Tar-pits attackers** — slows responses down (configurable) to burn their time and tooling.
- **Profiles behaviour** — classifies each source as `brute-force`, `secret-scanner`, `scanner`, `targeted-attack`, or `recon`.
- **Fights back passively** — feeds "successful" logins and "treasure" that lead attackers down a dead end.

## Features

- Fake login pages (`/admin`, `/wp-login.php`, `/api/v1/login`, …) that accept *anything* and hand back fake JWTs + session cookies
- Decoy secret endpoints (`/.env`, `/.git/config`, `/config.php`, `/etc/shadow`, `*.sql`)
- Per-IP behavioural profiling + classification
- Configurable tar-pit delay (longer for sensitive paths)
- JSONL event log for downstream SIEM/analysis
- Live auto-refreshing web dashboard at `/__anglerfish__/dashboard`

## Quick start

```bash
cargo run --release
# -> http://127.0.0.1:8080/__anglerfish__/dashboard
```

Then probe it like an attacker and watch the dashboard:

```bash
curl http://127.0.0.1:8080/.env
curl -X POST http://127.0.0.1:8080/login -d 'username=admin&password=admin'
curl http://127.0.0.1:8080/backup.sql
```

## Configuration

| Flag | Default | Description |
|------|---------|-------------|
| `--host` | `0.0.0.0` | Bind address |
| `--port` | `8080` | Bind port |
| `--tarpit-min-ms` | `2000` | Min delay for sensitive paths |
| `--tarpit-max-ms` | `6000` | Max delay for sensitive paths |
| `--log` | `anglerfish.jsonl` | JSONL event log path |

```bash
cargo run --release -- --port 9000 --tarpit-max-ms 10000 --log /var/log/anglerfish.jsonl
```

## Architecture

```
Browser/Dashboard ──► /__anglerfish__/*   (feed + HTML)
Everything else   ──► catch-all honeypot   (decoy content, tar-pit, classify)
                                │
                                ├──► analysis.rs   per-IP behavioural model
                                ├──► lures.rs      synthetic secrets & decoy payloads
                                └──► JSONL log     append-only event stream
```

## Security & legal

- **Educational/defensive tooling.** Deploy only on infrastructure you own or are
  authorised to operate.
- All credentials, tokens and hashes are **synthetic**. They are not real and do
  not authenticate to anything.
- Running a honeypot on networks you don't control may violate their policies.

## License

[MIT](LICENSE)
