"""Protected snapshots of an explicit installer inventory."""
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path


DNS_GUARD_FILES = (
    "/etc/familytraffic-dns.nft",
    "/etc/systemd/system/familytraffic-dns-guard.service",
    "/etc/systemd/system/docker.service.d/99-familytraffic-dns.conf",
)


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as journal:
        journal.write(data)
        journal.flush()
        os.fsync(journal.fileno())
    os.replace(journal.name, path)
    sync_dir(path.parent)


def checkpoint(directory, phase):
    atomic(directory / "state.json", json.dumps({"phase": phase}).encode())


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def inspect(path):
    if not os.path.lexists(path):
        return {"type": "absent"}
    info = path.lstat()
    record = dict(uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode))
    if path.is_symlink():
        record.update(type="link", target=os.readlink(path))
    elif path.is_file():
        record.update(type="file", sha256=digest(path))
    elif path.is_dir():
        record.update(type="directory", entries={p.name: inspect(p) for p in path.iterdir()})
    else:
        raise ValueError(f"Unsupported managed object {path}")
    return record


def copy_item(src, dst, record):
    kind = record["type"]
    if kind == "absent":
        return
    if kind == "directory":
        dst.mkdir(mode=0o700)
        for key, child in record["entries"].items():
            copy_item(src / key, dst / key, child)
    elif kind == "link":
        dst.symlink_to(record["target"])
    else:
        shutil.copyfile(src, dst)
    os.chown(dst, record["uid"], record["gid"], follow_symlinks=False)
    if kind != "link":
        os.chmod(dst, record["mode"])
        sync_dir(dst) if kind == "directory" else sync_file(dst)


def sync_file(path):
    with path.open("rb") as stream:
        os.fsync(stream.fileno())


def checked(path):
    if not path.is_absolute() or path == Path("/") or path.parent.resolve() != path.parent or ".." in path.parts:
        raise ValueError(f"Unsafe inventory path {path}")
    return path


def snapshot(directory, paths):
    directory.mkdir(mode=0o700)
    sync_dir(directory.parent)
    records = {}
    for i, path in enumerate(paths):
        path = checked(Path(path))
        if path in directory.parents or path == directory or str(path) in records:
            raise ValueError("Invalid snapshot inventory")
        records[str(path)] = inspect(path)
        copy_item(path, directory / str(i), records[str(path)])
    atomic(directory / "manifest.json", json.dumps(records).encode())
    atomic(directory / "checksum", digest(directory / "manifest.json").encode())
    verify(directory)
    checkpoint(directory, "saved")


def verify(directory, live=False, *, skip_live=()):
    if directory.is_symlink() or directory.stat().st_uid != os.geteuid() or directory.stat().st_mode & 0o077:
        raise ValueError("Unsafe backup directory")
    manifest = directory / "manifest.json"
    if digest(manifest) != (directory / "checksum").read_text():
        raise ValueError("Manifest checksum mismatch")
    records = json.loads(manifest.read_bytes())
    for i, (name, record) in enumerate(records.items()):
        path = checked(Path(name))
        if inspect(directory / str(i)) != record or (live and name not in skip_live and inspect(path) != record):
            raise ValueError(f"Snapshot mismatch for {path}")
    return records


def restore(directory, operation="restore"):
    records = verify(directory)
    skip = ()
    if operation in ("restore-guarded", "restore-guard"):
        if any(records.get(name) != {"type": "absent"} for name in DNS_GUARD_FILES):
            raise ValueError("Cannot verify the original absence of the DNS guard")
        # Application recovery runs between the two passes. Do not replay it on release.
        skip = DNS_GUARD_FILES if operation == "restore-guarded" else records.keys() - set(DNS_GUARD_FILES)
    for i, (name, record) in enumerate(records.items()):
        if name in skip:
            continue
        path = checked(Path(name))
        if inspect(path) == record:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            candidate = Path(tmp) / "restored"
            copy_item(directory / str(i), candidate, record)
            if path.is_dir() and not path.is_symlink():
                path.rename(Path(tmp) / "replaced")
            if record["type"] == "absent":
                path.unlink(missing_ok=True)
            else:
                os.replace(candidate, path)
            sync_dir(path.parent)
    verify(directory, live=True, skip_live=skip)
    if operation != "restore-guarded":
        checkpoint(directory, "files-restored")


if __name__ == "__main__":
    os.umask(0o077)
    operation, location, *args = sys.argv[1:]
    backup = checked(Path(location))
    if os.geteuid() or backup.parent != Path("/var/backups/familytraffic"):
        sys.exit("Expected protected installer backup")
    if operation == "snapshot":
        snapshot(backup, args)
    elif operation == "checkpoint":
        checkpoint(backup, *args)
    elif operation in ("restore", "restore-guarded", "restore-guard"):
        restore(backup, operation)
    elif operation in ("verify", "unchanged"):
        verify(backup, operation == "unchanged")
    else:
        sys.exit("Unknown snapshot operation")
