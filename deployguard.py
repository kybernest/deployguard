#!/usr/bin/env python3
"""DeployGuard — a production doctor for Laravel apps.

Born from real deploy incidents: a webroot whose directories were mode 2700
root-owned (PHP-FPM could not read the Blade sources, whole site 500 after
`view:clear`), root-run artisan commands poisoning the file cache, plaintext
database dumps left next to encrypted backups, and stale backups nobody
noticed. DeployGuard checks the things that actually break Laravel deploys
on aaPanel / shared hosting / plain VPS setups, in one command, with zero
dependencies.

Usage:
    deployguard [--path /www/wwwroot/myapp] [--json]
                [--backup-dir DIR ...] [--max-backup-age-hours 26]
                [--strict]

Exit codes: 0 = all checks pass, 1 = warnings only, 2 = failures.
With --strict, warnings also exit 2 (for CI gates).

Secrets are never printed: .env values are inspected for presence/shape
only, never echoed.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "0.1.0"

PASS, WARN, FAIL = "pass", "warn", "fail"


@dataclass
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""


@dataclass
class Report:
    path: str
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, status: str, detail: str, fix: str = "") -> None:
        self.checks.append(Check(name, status, detail, fix))

    @property
    def worst(self) -> str:
        if any(c.status == FAIL for c in self.checks):
            return FAIL
        if any(c.status == WARN for c in self.checks):
            return WARN
        return PASS

    def to_dict(self) -> dict:
        return {
            "tool": "deployguard",
            "version": __version__,
            "path": self.path,
            "result": self.worst,
            "checks": [vars(c) for c in self.checks],
        }


def parse_env(path: Path) -> dict[str, str]:
    """Parse a .env file without ever exposing values to output."""
    env: dict[str, str] = {}
    try:
        for line in path.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return env


def mode_of(p: Path) -> int | None:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None


def check_laravel_root(root: Path, r: Report) -> bool:
    markers = ["artisan", "composer.json", ".env"]
    missing = [m for m in markers if not (root / m).exists()]
    if missing:
        r.add("laravel-root", FAIL,
              f"Missing {', '.join(missing)} — is this a Laravel app root?",
              "Point --path at the directory containing artisan and .env.")
        return False
    r.add("laravel-root", PASS, "artisan, composer.json and .env present")
    return True


def check_env_file(root: Path, env: dict[str, str], r: Report) -> None:
    env_path = root / ".env"
    mode = mode_of(env_path)
    if mode is not None and mode & 0o077:
        r.add("env-permissions", FAIL,
              f".env is mode {mode:04o} — group/other can read your secrets",
              "chmod 600 .env (and make sure the PHP-FPM user owns it).")
    else:
        r.add("env-permissions", PASS, f".env mode {mode:04o}" if mode else ".env present")

    if not env.get("APP_KEY"):
        r.add("app-key", FAIL, "APP_KEY is empty — encrypted data and sessions will break",
              "php artisan key:generate (only on a fresh app; rotating breaks existing encrypted data).")
    else:
        r.add("app-key", PASS, "APP_KEY is set")

    app_env = env.get("APP_ENV", "")
    debug = env.get("APP_DEBUG", "").lower() in ("true", "1", "yes")
    if app_env == "production" and debug:
        r.add("debug-mode", FAIL, "APP_DEBUG=true in production — stack traces leak paths and config",
              "Set APP_DEBUG=false in .env, then php artisan config:clear.")
    elif debug:
        r.add("debug-mode", WARN, f"APP_DEBUG=true (APP_ENV={app_env or 'unset'})",
              "Fine locally; never in production.")
    else:
        r.add("debug-mode", PASS, "APP_DEBUG is off")

    queue = env.get("QUEUE_CONNECTION", "sync")
    if app_env == "production" and queue == "sync":
        r.add("queue-driver", WARN,
              "QUEUE_CONNECTION=sync in production — jobs run inside web requests and slow them down",
              "Use database or redis with a supervised queue worker.")
    else:
        r.add("queue-driver", PASS, f"QUEUE_CONNECTION={queue}")

    if app_env == "production" and env.get("SESSION_DRIVER") == "file":
        r.add("session-driver", WARN, "SESSION_DRIVER=file in production",
              "database or redis survives deploys and multiple servers better.")
    else:
        r.add("session-driver", PASS, f"SESSION_DRIVER={env.get('SESSION_DRIVER', 'file (default)')}")


def check_directory_permissions(root: Path, r: Report) -> None:
    """The 2700-root-dir incident: dirs PHP-FPM cannot traverse."""
    unreadable: list[str] = []
    group_only: list[str] = []
    world_writable: list[str] = []
    checked = 0
    for dirpath, dirnames, _ in os.walk(root):
        # Skip vendor/node_modules internals for speed, but check their roots.
        rel = Path(dirpath).relative_to(root)
        if rel.parts and rel.parts[0] in ("vendor", "node_modules") and len(rel.parts) > 1:
            dirnames[:] = []
            continue
        if len(rel.parts) > 4:
            dirnames[:] = []
        checked += 1
        mode = mode_of(Path(dirpath))
        if mode is None:
            continue
        if not (mode & 0o055):  # neither group nor others can read+traverse
            unreadable.append(f"{rel} ({mode:04o})")
        elif not (mode & 0o005):  # group-only: fine only if FPM user is in that group
            group_only.append(f"{rel} ({mode:04o})")
        if mode & 0o002:
            world_writable.append(f"{rel} ({mode:04o})")
    if unreadable:
        shown = ", ".join(unreadable[:5]) + (" …" if len(unreadable) > 5 else "")
        r.add("directory-permissions", FAIL,
              f"{len(unreadable)} director{'y' if len(unreadable)==1 else 'ies'} not readable/traversable by others: {shown}. "
              "If PHP-FPM runs as a different user (www, www-data), it cannot read these — classic whole-site 500 after view:clear.",
              "Re-apply webroot permissions after every rsync/tar deploy: chown -R <fpm-user> and dirs 755, files 644, .env 600.")
    elif group_only:
        shown = ", ".join(group_only[:5]) + (" …" if len(group_only) > 5 else "")
        r.add("directory-permissions", WARN,
              f"{len(group_only)} directories are group-only readable: {shown}. "
              "Fine if the PHP-FPM user belongs to that group; a whole-site 500 if it does not.",
              "Verify the FPM pool user/group, or use dirs 755.")
    else:
        r.add("directory-permissions", PASS, f"{checked} directories traversable")
    if world_writable:
        shown = ", ".join(world_writable[:5]) + (" …" if len(world_writable) > 5 else "")
        r.add("world-writable", WARN, f"World-writable directories: {shown}",
              "chmod 755 unless the app truly needs otherwise.")


def check_writable(root: Path, r: Report) -> None:
    for rel in ("storage", "storage/framework/cache", "storage/framework/sessions",
                "storage/framework/views", "storage/logs", "bootstrap/cache"):
        p = root / rel
        if not p.exists():
            r.add(f"writable:{rel}", WARN, f"{rel} does not exist",
                  "Create it and give the PHP-FPM user write access.")
        elif not os.access(p, os.W_OK):
            r.add(f"writable:{rel}", FAIL,
                  f"{rel} is not writable by the current user ({os.environ.get('USER', '?')})",
                  "chown to the PHP-FPM user; storage and bootstrap/cache usually 775.")
        else:
            r.add(f"writable:{rel}", PASS, f"{rel} writable")


def check_storage_link(root: Path, r: Report) -> None:
    link = root / "public" / "storage"
    if link.is_symlink():
        if link.exists():
            r.add("storage-link", PASS, "public/storage symlink resolves")
        else:
            r.add("storage-link", FAIL, "public/storage is a broken symlink",
                  "php artisan storage:link (remove the broken link first).")
    elif (root / "storage" / "app" / "public").exists():
        r.add("storage-link", WARN, "public/storage missing — uploaded public files will 404",
              "php artisan storage:link")
    else:
        r.add("storage-link", PASS, "no public storage in use")


def check_vendor(root: Path, r: Report) -> None:
    if (root / "vendor" / "autoload.php").exists():
        r.add("vendor", PASS, "vendor/autoload.php present")
    else:
        r.add("vendor", FAIL, "vendor/ missing or incomplete",
              "composer install --no-dev --optimize-autoloader")
    if not (root / "composer.lock").exists():
        r.add("composer-lock", WARN, "composer.lock missing — deploys are not reproducible",
              "Commit composer.lock and deploy with composer install, not update.")


def check_log_size(root: Path, r: Report, limit_mb: int = 100) -> None:
    logs = root / "storage" / "logs"
    total = 0
    if logs.exists():
        for p in logs.glob("*.log"):
            try:
                total += p.stat().st_size
            except OSError:
                pass
    mb = total / (1024 * 1024)
    if mb > limit_mb:
        r.add("log-size", WARN, f"storage/logs is {mb:.0f} MB",
              "Enable daily log rotation (LOG_CHANNEL=daily) and prune old logs.")
    else:
        r.add("log-size", PASS, f"storage/logs {mb:.1f} MB")


BACKUP_SUFFIXES = (".age", ".sql", ".sql.gz", ".dump", ".zip", ".tar", ".tar.gz", ".tgz")
PLAINTEXT_SUFFIXES = (".sql", ".dump")


def check_backups(dirs: list[Path], max_age_hours: float, r: Report) -> None:
    if not dirs:
        r.add("backups", WARN, "No --backup-dir given; backup freshness not checked",
              "deployguard --backup-dir /path/to/backups")
        return
    newest: tuple[float, Path] | None = None
    plaintext: list[Path] = []
    for d in dirs:
        if not d.exists():
            r.add("backups", FAIL, f"Backup directory does not exist: {d}")
            continue
        for p in d.rglob("*"):
            if not p.is_file():
                continue
            name = p.name.lower()
            if name.endswith(PLAINTEXT_SUFFIXES):
                plaintext.append(p)
            if name.endswith(BACKUP_SUFFIXES):
                mtime = p.stat().st_mtime
                if newest is None or mtime > newest[0]:
                    newest = (mtime, p)
    if plaintext:
        shown = ", ".join(str(p) for p in plaintext[:3])
        r.add("backup-plaintext", FAIL,
              f"Plaintext database dump(s) at rest: {shown}. A leaked dump is a leaked database (and often .env secrets inside app tars).",
              "Encrypt backups (e.g. age), verify decrypt + checksum, then shred plaintext.")
    if newest is None:
        r.add("backups", FAIL, "No backup files found in the given directories")
        return
    age_h = (time.time() - newest[0]) / 3600
    if age_h > max_age_hours:
        r.add("backups", FAIL,
              f"Newest backup is {age_h:.1f}h old ({newest[1].name}); limit is {max_age_hours}h",
              "Check the backup cron/script — silent backup failure is the usual cause.")
    else:
        r.add("backups", PASS, f"Newest backup {age_h:.1f}h old ({newest[1].name})")


def run(root: Path, backup_dirs: list[Path], max_backup_age_hours: float) -> Report:
    r = Report(path=str(root))
    if not check_laravel_root(root, r):
        return r
    env = parse_env(root / ".env")
    check_env_file(root, env, r)
    check_directory_permissions(root, r)
    check_writable(root, r)
    check_storage_link(root, r)
    check_vendor(root, r)
    check_log_size(root, r)
    check_backups(backup_dirs, max_backup_age_hours, r)
    return r


ICONS = {PASS: "✓", WARN: "!", FAIL: "✗"}


def print_human(r: Report) -> None:
    print(f"DeployGuard {__version__} — {r.path}\n")
    for c in r.checks:
        print(f"  {ICONS[c.status]} {c.name}: {c.detail}")
        if c.fix and c.status != PASS:
            print(f"      fix: {c.fix}")
    counts = {s: sum(1 for c in r.checks if c.status == s) for s in (PASS, WARN, FAIL)}
    print(f"\n{counts[PASS]} pass, {counts[WARN]} warn, {counts[FAIL]} fail → {r.worst.upper()}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="deployguard", description=__doc__.splitlines()[0])
    ap.add_argument("--path", default=".", help="Laravel app root (default: current directory)")
    ap.add_argument("--backup-dir", action="append", default=[],
                    help="Directory containing backups; repeatable")
    ap.add_argument("--max-backup-age-hours", type=float, default=26.0,
                    help="Fail if the newest backup is older than this (default 26)")
    ap.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    ap.add_argument("--strict", action="store_true", help="Warnings also exit 2 (CI gate)")
    ap.add_argument("--version", action="version", version=f"deployguard {__version__}")
    args = ap.parse_args(argv)

    report = run(Path(args.path).resolve(),
                 [Path(d).expanduser() for d in args.backup_dir],
                 args.max_backup_age_hours)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print_human(report)
    if report.worst == FAIL or (args.strict and report.worst == WARN):
        return 2
    return 1 if report.worst == WARN else 0


if __name__ == "__main__":
    sys.exit(main())
