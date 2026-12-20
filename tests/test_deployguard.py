import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import deployguard as dg


def make_app(root: Path, env_extra: str = "", env_mode: int = 0o600) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "artisan").write_text("#!/usr/bin/env php\n")
    (root / "composer.json").write_text("{}")
    (root / "composer.lock").write_text("{}")
    (root / ".env").write_text(
        "APP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=base64:secretsecret\n"
        "QUEUE_CONNECTION=redis\nSESSION_DRIVER=redis\n" + env_extra)
    os.chmod(root / ".env", env_mode)
    for rel in ("storage/framework/cache", "storage/framework/sessions",
                "storage/framework/views", "storage/logs", "bootstrap/cache",
                "storage/app/public", "public", "vendor"):
        (root / rel).mkdir(parents=True, exist_ok=True)
    (root / "vendor/autoload.php").write_text("<?php")
    if not (root / "public/storage").is_symlink():
        os.symlink(root / "storage/app/public", root / "public/storage")
    for dirpath, _, _ in os.walk(root):
        os.chmod(dirpath, 0o755)
    return root


def statuses(report):
    return {c.name: c.status for c in report.checks}


class DeployGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_app(Path(self.tmp.name) / "app")
        self.backups = Path(self.tmp.name) / "backups"
        self.backups.mkdir()
        (self.backups / "db.dump.age").write_bytes(b"encrypted")

    def tearDown(self):
        self.tmp.cleanup()

    def run_dg(self, **kw):
        return dg.run(self.root, kw.get("backup_dirs", [self.backups]),
                      kw.get("max_age", 26.0))

    def test_healthy_app_passes(self):
        r = self.run_dg()
        self.assertEqual(r.worst, dg.PASS, [vars(c) for c in r.checks if c.status != dg.PASS])

    def test_not_laravel_fails(self):
        r = dg.run(Path(self.tmp.name), [], 26.0)
        self.assertEqual(statuses(r)["laravel-root"], dg.FAIL)

    def test_world_readable_env_fails(self):
        os.chmod(self.root / ".env", 0o644)
        self.assertEqual(statuses(self.run_dg())["env-permissions"], dg.FAIL)

    def test_debug_in_production_fails(self):
        make_app(self.root, env_extra="")
        (self.root / ".env").write_text(
            "APP_ENV=production\nAPP_DEBUG=true\nAPP_KEY=x\nQUEUE_CONNECTION=redis\n")
        os.chmod(self.root / ".env", 0o600)
        self.assertEqual(statuses(self.run_dg())["debug-mode"], dg.FAIL)

    def test_secret_never_printed(self):
        r = self.run_dg()
        blob = str(r.to_dict())
        self.assertNotIn("secretsecret", blob)

    def test_unreadable_directory_fails(self):
        secret_dir = self.root / "resources" / "views"
        secret_dir.mkdir(parents=True)
        os.chmod(secret_dir, 0o2700)
        try:
            self.assertEqual(statuses(self.run_dg())["directory-permissions"], dg.FAIL)
        finally:
            os.chmod(secret_dir, 0o755)

    def test_stale_backup_fails(self):
        old = time.time() - 72 * 3600
        os.utime(self.backups / "db.dump.age", (old, old))
        self.assertEqual(statuses(self.run_dg())["backups"], dg.FAIL)

    def test_plaintext_dump_fails(self):
        (self.backups / "db.sql").write_text("CREATE TABLE users...")
        self.assertEqual(statuses(self.run_dg())["backup-plaintext"], dg.FAIL)

    def test_missing_backup_dir_fails(self):
        r = self.run_dg(backup_dirs=[Path(self.tmp.name) / "nope"])
        self.assertEqual(statuses(r)["backups"], dg.FAIL)

    def test_broken_storage_link_fails(self):
        (self.root / "public/storage").unlink()
        os.symlink(self.root / "gone", self.root / "public/storage")
        self.assertEqual(statuses(self.run_dg())["storage-link"], dg.FAIL)

    def test_exit_codes(self):
        self.assertEqual(dg.main(["--path", str(self.root),
                                  "--backup-dir", str(self.backups)]), 0)
        os.chmod(self.root / ".env", 0o644)
        self.assertEqual(dg.main(["--path", str(self.root),
                                  "--backup-dir", str(self.backups)]), 2)


if __name__ == "__main__":
    unittest.main()
