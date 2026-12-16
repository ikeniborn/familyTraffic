import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from lib import deployment_snapshot as deployment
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

    def test_guard_release_survives_interruption_after_each_dependency(self):
        # Preserve the production release order when redirecting paths into the fixture.
        guard = tuple(str(self.root / Path(name).name) for name in deployment.DNS_GUARD_FILES)
        rules = self.root / "familytraffic-dns.nft"
        unit = self.root / "familytraffic-dns-guard.service"
        docker = self.root / "99-familytraffic-dns.conf"
        self.path.write_text("original")
        # A previous backup has the dependency targets first and application data in between.
        snapshot(self.backup, [rules, self.path, unit, docker])
        for path in (rules, unit, docker):
            path.write_text("protection")
        original_sync = deployment.sync_dir

        def interrupt(directory):
            original_sync(directory)
            if directory == self.root and not target.exists():
                raise InterruptedError

        with patch.object(deployment, 'DNS_GUARD_FILES', guard):
            restore(self.backup, "restore-guarded")
            for target, keep_unit in ((docker, True), (unit, False)):
                with patch.object(deployment, "sync_dir", interrupt), self.assertRaises(InterruptedError):
                    restore(self.backup, "restore-guard")
                self.assertFalse(docker.exists())
                self.assertEqual(unit.exists(), keep_unit)
                self.assertTrue(rules.exists())
                restore(self.backup, "restore-guarded")
            restore(self.backup, "restore-guard")
            verify(self.backup, live=True)

    def test_guard_release_requires_verified_dropin_absence_before_removing_unit(self):
        docker, unit, rules = [self.root / name for name in ('docker.conf', 'guard.service', 'guard.nft')]
        snapshot(self.backup, [docker, unit, rules])
        for path in (docker, unit, rules):
            path.write_text("protection")

        def restore_dependency(directory):
            if directory == self.root:
                docker.write_text("requires guard")

        with patch.object(deployment, 'DNS_GUARD_FILES', tuple(map(str, (docker, unit, rules)))), \
                patch.object(deployment, 'sync_dir', restore_dependency), self.assertRaises(ValueError):
            restore(self.backup, "restore-guard")
        self.assertTrue(unit.exists())
        self.assertTrue(rules.exists())

    def prepare_hook(self, managed=False):
        hook = self.root / "loc-11-familytraffic-dns"
        if managed:
            hook.write_text("managed")
            hook.chmod(0o755)
        snapshot(self.backup, [hook])
        stage = self.backup / "stage"
        stage.mkdir()
        (stage / hook.name).write_text("managed")
        (stage / hook.name).chmod(0o755)
        hooks = patch.object(deployment, 'DNS_OPENNEBULA_HOOKS', (str(hook),))
        hooks.start()
        self.addCleanup(hooks.stop)
        return hook

    def test_hook_restore_rejects_foreign_or_untrusted_replacements_at_removal(self):
        hook = self.prepare_hook()
        for data, mode in (("foreign", 0o755), ("managed", 0o700)):
            hook.write_text(data)
            hook.chmod(mode)
            with self.assertRaises(ValueError):
                restore(self.backup)
            self.assertEqual(hook.read_text(), data)
        hook.chmod(0o755)
        linked = self.root / "linked"
        linked.hardlink_to(hook)
        with self.assertRaises(ValueError):
            restore(self.backup)
        self.assertTrue(hook.exists())
        hook.unlink()
        hook.symlink_to(linked)
        with self.assertRaises(ValueError):
            restore(self.backup)
        self.assertTrue(hook.is_symlink())
        hook.unlink()
        linked.rename(hook)
        restore(self.backup)
        self.assertFalse(hook.exists())

    def test_missing_managed_hook_recovery_never_replaces_a_competing_publication(self):
        hook = self.prepare_hook(managed=True)
        hook.unlink()
        copy = deployment.copy_item

        def publish_competitor(source, destination, record):
            copy(source, destination, record)
            hook.write_text("foreign")
            hook.chmod(0o755)

        with patch.object(deployment, "copy_item", publish_competitor), self.assertRaises(ValueError):
            restore(self.backup)
        self.assertEqual(hook.read_text(), "foreign")
        hook.unlink()
        restore(self.backup)
        self.assertEqual(hook.read_text(), "managed")
        self.assertEqual(hook.stat().st_nlink, 1)
        verify(self.backup, live=True)

    def test_removing_an_owned_hook_allows_access_time_changes_from_verification(self):
        hook = self.prepare_hook()
        hook.write_text("managed")
        hook.chmod(0o755)
        os.utime(hook, (1, 2))
        restore(self.backup)
        self.assertFalse(hook.exists())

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
