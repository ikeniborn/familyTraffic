import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from lib.deployment_snapshot import checkpoint, restore, snapshot, verify


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backup = self.root / "backup"
        self.path = self.root / "config"

    def test_absence(self):
        snapshot(self.backup, [self.path])
        self.path.write_text("changed")
        restore(self.backup)
        self.assertFalse(self.path.exists())

    def test_guarded_restore_keeps_boot_protection_until_release_and_only_releases_the_guard(self):
        guard = {str(self.root / f) for f in ('guard.nft', 'guard.service', 'docker.conf')}
        self.path.write_text("original")
        snapshot(self.backup, [self.path, *guard])
        self.path.write_text("new")
        for path in guard:
            Path(path).write_text("protection")
        with patch("lib.deployment_snapshot.DNS_GUARD_FILES", guard):
            restore(self.backup, "restore-guarded")
            self.assertEqual(self.path.read_text(), "original")
            for path in guard:
                self.assertEqual(Path(path).read_text(), "protection")
            self.path.write_text("application restarted")
            restore(self.backup, "restore-guard")
            self.assertEqual(self.path.read_text(), "application restarted")
            for path in guard:
                self.assertFalse(Path(path).exists())

    def test_guarded_restore_requires_all_guard_files_originally_absent(self):
        self.path.write_text("existing")
        snapshot(self.backup, [self.path])
        self.path.write_text("keep")
        for path in (self.path, self.root / "missing"):
            with patch("lib.deployment_snapshot.DNS_GUARD_FILES", {str(path)}):
                for action in ("restore-guarded", "restore-guard"):
                    with self.assertRaises(ValueError):
                        restore(self.backup, action)
                    self.assertEqual(self.path.read_text(), "keep")

    def test_links_and_permissions(self):
        self.path.mkdir()
        target = self.path / "target"
        target.write_text("ok")
        target.chmod(0o640)
        link = self.path / "link"
        link.symlink_to("target")
        snapshot(self.backup, [self.path])
        checkpoint(self.backup, "applying")
        (self.backup / ".partial").write_text("{")
        self.assertEqual(json.loads((self.backup / "state.json").read_text())["phase"], "applying")
        other = self.root / "other"
        other.write_text("neighbor")
        link.unlink()
        link.symlink_to(other)
        target.unlink()
        restore(self.backup)
        self.assertEqual(link.read_text(), "ok")
        self.assertEqual(str(link.readlink()), "target")
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)
        self.assertEqual(other.read_text(), "neighbor")

    def test_damage_prevents_all_writes(self):
        self.path.write_text("old")
        snapshot(self.backup, [self.path])
        verify(self.backup)
        self.path.write_text("current")
        (self.backup / "0").write_bytes(b"")
        with self.assertRaises(ValueError):
            restore(self.backup)
        (self.backup / "manifest.json").write_text("[]")
        with self.assertRaises(ValueError):
            restore(self.backup)
        self.assertEqual(self.path.read_text(), "current")

    def test_reject_ancestor_link(self):
        self.path.symlink_to(self.root)
        with self.assertRaises(ValueError):
            snapshot(self.backup, [self.path / "outside"])

    def test_user_lock_contention(self):
        script = Path("lib/reinstall.sh").read_text().split("lock_deployment() {")[1]
        script = ("lock_deployment() {" + script).replace("/var/lock/", str(self.root) + "/")
        result = subprocess.run(["bash", "-c", script + """
exec 199>""" + str(self.root) + """/familytraffic_users.lock
flock -x 199 && lock_deployment
"""], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"User update", result.stderr)
