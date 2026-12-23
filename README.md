# DeployGuard

**A production doctor for Laravel apps.** One command checks the things that
actually break Laravel deploys on aaPanel, shared hosting, and plain VPS
setups — before your users find them.

Zero dependencies. Python 3.10+. Secrets are never printed.

## Why this exists

These checks were born from real incidents:

- A webroot whose directories were mode `2700` root-owned after an rsync.
  PHP-FPM (running as `www`) could not read the Blade sources. The site
  looked fine from compiled views — until `php artisan view:clear` forced
  recompilation and the **whole site went 500**.
- A tarball deploy that restored source-directory permissions onto the
  webroot itself. nginx workers could not `stat()` anything: site-wide 404.
- Plaintext database dumps sitting next to encrypted backups.
- A daily backup job silently pulling from a decommissioned server after a
  migration — fresh-looking, useless backups.
- `APP_DEBUG=true` and world-readable `.env` files on production.

DeployGuard turns that scar tissue into a checklist you can run after every
deploy, in cron, or as a CI gate.

## Install

```bash
# Single file, no install:
curl -O https://raw.githubusercontent.com/kybernest/deployguard/main/deployguard.py
python3 deployguard.py --path /www/wwwroot/myapp

# Or with pipx, straight from GitHub:
pipx install git+https://github.com/kybernest/deployguard.git
```

## Usage

```bash
deployguard --path /www/wwwroot/myapp --backup-dir /root/backups
deployguard --path . --json            # machine-readable
deployguard --path . --strict          # warnings fail too (CI gate)
deployguard --backup-dir /backups --max-backup-age-hours 26
```

Exit codes: `0` all pass, `1` warnings only, `2` failures.

Example output:

```
DeployGuard 0.1.0 — /www/wwwroot/myapp

  ✓ laravel-root: artisan, composer.json and .env present
  ✗ env-permissions: .env is mode 0644 — group/other can read your secrets
      fix: chmod 600 .env (and make sure the PHP-FPM user owns it).
  ✗ directory-permissions: 14 directories not readable/traversable by others:
    resources/views (2700) … If PHP-FPM runs as a different user (www,
    www-data), it cannot read these — classic whole-site 500 after view:clear.
      fix: Re-apply webroot permissions after every rsync/tar deploy…
  ✓ backups: Newest backup 3.2h old (db.dump.age)

14 pass, 1 warn, 2 fail → FAIL
```

## What it checks

| Check | Catches |
|---|---|
| `laravel-root` | Wrong `--path` |
| `env-permissions` | `.env` readable by group/other |
| `app-key` | Missing `APP_KEY` |
| `debug-mode` | `APP_DEBUG=true` in production |
| `queue-driver` / `session-driver` | `sync` queue / file sessions in production |
| `directory-permissions` | Dirs PHP-FPM cannot traverse (the 2700 incident); group-only dirs flagged for verification |
| `world-writable` | 777-style directories |
| `writable:*` | `storage/`, `bootstrap/cache` not writable |
| `storage-link` | Missing/broken `public/storage` symlink |
| `vendor` / `composer-lock` | Incomplete vendor, unreproducible deploys |
| `log-size` | Runaway `storage/logs` |
| `backups` | No backups, stale backups (silent cron failure), missing backup dir |
| `backup-plaintext` | Unencrypted `.sql` / `.dump` files at rest |
| `webroot-exposed` | `.git/`, `.sql`/`.dump` dumps or Postman collections sitting in the webroot |
| `cors-wildcard` | `allowed_origins: ['*']` in `config/cors.php` (fail when credentials are also on) |
| `sqlite-permissions` | SQLite database file readable by group/other (644) |
| `debug-packages` | Telescope / Debugbar / Ignition in production `require` instead of `require-dev` |
| `composer-lock-age` | `composer.lock` older than 30 days — a proxy for unpatched advisories; run `composer audit` |
| `app-url` / `session-secure-cookie` | Plain-http `APP_URL`, or secure session cookie explicitly disabled, in production |

## Roadmap

- Queue worker / scheduler liveness (supervisor + heartbeat)
- Opcache stale-view detection
- SSL certificate expiry
- aaPanel / Forge / Ploi presets
- `--fix` for safe, reversible fixes (permissions, storage link)

## Contributing

Issues and PRs welcome — especially new checks born from your own deploy
incidents. Every check needs a test in `tests/test_deployguard.py`.

```bash
python3 -m unittest discover -s tests
```

## License

MIT — see [LICENSE](LICENSE).

Built by [Kybernest](https://kybernest.com).
