#!/usr/bin/env python3
"""Root-safe atomic file installer into unprivileged user directories (`O_NOFOLLOW` + `dir_fd`).

Eliminates root-vs-user TOCTOU symlink races when writing immutable root-owned configs
(`/home/claude/.claude/settings.json`, `CLAUDE.md`, etc.) inside a user-owned home tree.
Every directory component is traversed with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, the file
is staged via `O_EXCL | O_NOFOLLOW` inside the opened `dir_fd`, `os.replace` swaps it using
`dir_fd`, and Linux `FS_IOC_SETFLAGS` (`FS_IMMUTABLE_FL`) is toggled directly on the open fd.

Usage:
  cc-safe-write.py <src_file> <base_dir> <rel_dst> <octal_mode> <uid>:<gid>
                   [--dir-uid-gid <uid>:<gid>] [--dir-mode <octal>] [--immutable]
"""
from __future__ import annotations

import errno
import fcntl
import grp
import os
import pwd
import secrets
import stat
import struct
import sys

# Linux ext4/xfs ioctl numbers on 64-bit kernels (x86_64/aarch64)
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_IMMUTABLE_FL = 0x00000010


def resolve_id(spec: str) -> tuple[int, int]:
    u_s, g_s = spec.split(":", 1)
    uid = int(u_s) if u_s.isdigit() else pwd.getpwnam(u_s).pw_uid
    gid = int(g_s) if g_s.isdigit() else grp.getgrnam(g_s).gr_gid
    return uid, gid


def set_immutable_fd(fd: int, enable: bool) -> None:
    if not sys.platform.startswith("linux"):
        return
    buf = bytearray(8)
    try:
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
    except OSError as exc:
        if exc.errno in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL):
            return
        raise
    flags = struct.unpack_from("i", buf, 0)[0]
    new_flags = (flags | FS_IMMUTABLE_FL) if enable else (flags & ~FS_IMMUTABLE_FL)
    if new_flags == flags:
        return
    struct.pack_into("i", buf, 0, new_flags)
    try:
        fcntl.ioctl(fd, FS_IOC_SETFLAGS, buf, True)
    except OSError as exc:
        if exc.errno in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL):
            return
        raise


def open_dir_nofollow(path_or_name: str, dir_fd: int | None = None) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if dir_fd is None:
        return os.open(path_or_name, flags)
    return os.open(path_or_name, flags, dir_fd=dir_fd)


def safe_install(
    src_file: str,
    base_dir: str,
    rel_dst: str,
    mode: int,
    uid: int,
    gid: int,
    dir_uid_gid: tuple[int, int] | None = None,
    dir_mode: int = 0o750,
    immutable: bool = False,
) -> None:
    parts = [p for p in rel_dst.split("/") if p]
    if not parts or rel_dst.startswith("/") or any(p in (".", "..") for p in parts):
        raise ValueError(f"Unsafe relative destination path: {rel_dst!r}")

    with open(src_file, "rb") as sf:
        payload = sf.read()

    # Traverse every component from base_dir using O_NOFOLLOW + dir_fd
    cur_fd = open_dir_nofollow(base_dir)
    try:
        for seg in parts[:-1]:
            try:
                next_fd = open_dir_nofollow(seg, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(seg, dir_mode, dir_fd=cur_fd)
                next_fd = open_dir_nofollow(seg, dir_fd=cur_fd)
                if dir_uid_gid is not None and os.geteuid() == 0:
                    os.fchown(next_fd, dir_uid_gid[0], dir_uid_gid[1])
                os.fchmod(next_fd, dir_mode)
            os.close(cur_fd)
            cur_fd = next_fd

        dst_name = parts[-1]
        # Inspect existing entry safely via dir_fd; clear immutable bit or unlink symlink
        try:
            st = os.lstat(dst_name, dir_fd=cur_fd)
        except FileNotFoundError:
            st = None

        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                os.unlink(dst_name, dir_fd=cur_fd)
            elif stat.S_ISREG(st.st_mode):
                old_fd = os.open(dst_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=cur_fd)
                try:
                    set_immutable_fd(old_fd, False)
                finally:
                    os.close(old_fd)
            else:
                raise RuntimeError(f"Refusing to overwrite non-regular entry: {rel_dst}")

        tmp_name = f".{dst_name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        tmp_fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=cur_fd,
        )
        try:
            view = memoryview(payload)
            while view:
                n = os.write(tmp_fd, view)
                view = view[n:]
            os.fchmod(tmp_fd, mode)
            if os.geteuid() == 0:
                os.fchown(tmp_fd, uid, gid)
            os.fsync(tmp_fd)
            os.replace(tmp_name, dst_name, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            if immutable:
                set_immutable_fd(tmp_fd, True)
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
            raise
        finally:
            os.close(tmp_fd)
    finally:
        os.close(cur_fd)


def main() -> int:
    args = sys.argv[1:]
    if len(args) < 5:
        print(
            "Usage: cc-safe-write.py <src_file> <base_dir> <rel_dst> <octal_mode> <uid>:<gid> "
            "[--dir-uid-gid <uid>:<gid>] [--dir-mode <octal>] [--immutable]",
            file=sys.stderr,
        )
        return 2
    src_file, base_dir, rel_dst, mode_s, owner_s = args[:5]
    mode = int(mode_s, 8)
    uid, gid = resolve_id(owner_s)
    dir_uid_gid: tuple[int, int] | None = None
    dir_mode = 0o750
    immutable = False

    i = 5
    while i < len(args):
        a = args[i]
        if a == "--immutable":
            immutable = True
            i += 1
        elif a == "--dir-uid-gid" and i + 1 < len(args):
            dir_uid_gid = resolve_id(args[i + 1])
            i += 2
        elif a == "--dir-mode" and i + 1 < len(args):
            dir_mode = int(args[i + 1], 8)
            i += 2
        else:
            print(f"Unknown option: {a}", file=sys.stderr)
            return 2

    try:
        safe_install(
            src_file=src_file,
            base_dir=base_dir,
            rel_dst=rel_dst,
            mode=mode,
            uid=uid,
            gid=gid,
            dir_uid_gid=dir_uid_gid,
            dir_mode=dir_mode,
            immutable=immutable,
        )
    except Exception as exc:
        print(f"cc-safe-write error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
