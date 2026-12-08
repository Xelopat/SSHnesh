import hashlib
import fcntl
import json
import os
from pathlib import Path
import stat
import sys


def main():
    action, directory, script, interpreter, expected_hash, expected_uid, *args = sys.argv[1:]
    root = Path(directory).resolve(strict=True)
    path = Path(script).resolve(strict=True)
    if root not in path.parents:
        raise ValueError("Script is outside the approved directory.")
    with open_regular(path) as source:
        content = source.read(4 * 1024 * 1024 + 1)
    if len(content) > 4 * 1024 * 1024:
        raise ValueError("Script is larger than 4 MiB.")
    if interpreter == "direct" and (not content.startswith(b"#!") or not os.access(path, os.X_OK)):
        raise ValueError("Direct launch requires an executable script with a shebang.")
    digest = hashlib.sha256(content).hexdigest()
    uid = os.geteuid()
    if action == "inspect":
        print(json.dumps({
            "sha256": digest,
            "uid": uid,
            "directory": str(root),
            "sealedScript": hasattr(os, "memfd_create") and hasattr(fcntl, "F_ADD_SEALS"),
        }))
        return
    if action not in ("run", "run-approved") or digest != expected_hash or str(uid) != expected_uid:
        raise ValueError("Script content or SSH user changed. Launch was refused.")
    if action == "run-approved":
        if uid == 0 or str(root) != directory:
            raise ValueError("Saved permissions require the original directory and a non-root account.")
        path = sealed_copy(path, content)
    os.chdir(root)
    if interpreter == "direct":
        os.execv(path, [str(path), *args])
    program = {"bash": "/bin/bash", "sh": "/bin/sh", "python3": "/usr/bin/python3"}[interpreter]
    os.execv(program, [program, "--", str(path), *args])


def sealed_copy(path, content):
    fd = os.memfd_create(path.name, os.MFD_ALLOW_SEALING)
    with os.fdopen(os.dup(fd), "wb") as target:
        target.write(content)
    os.fchmod(fd, 0o500)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK
                | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
    os.set_inheritable(fd, True)
    return Path(f"/proc/self/fd/{fd}")


def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    file = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        file.close()
        raise ValueError("Path is not a regular script file.")
    return file


try:
    main()
except (OSError, ValueError, KeyError) as error:
    sys.exit(str(error))
