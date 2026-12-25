#!/usr/bin/env python3
"""Root-safe atomic file installer into unprivileged user directories (`O_NOFOLLOW` + `dir_fd`).

Eliminates root-vs-user TOCTOU symlink, FIFO, and temp-swap races when writing or removing
root-owned configs (`/home/claude/.claude/settings.json`, `CLAUDE.md`, etc.) inside a user-owned
home tree:
  - Every directory component is traversed with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`.
  - Existing files are opened with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (immune to FIFO hangs)
    and verified via `os.fstat(fd)`.
  - New content is staged, `fchmod`/`fchown`/`fsync`'d BEFORE clearing `FS_IMMUTABLE_FL` on the
    previous file, and `FS_IMMUTABLE_FL` is restored on failure.
  - After `os.replace(..., src_dir_fd, dst_dir_fd)`, the destination is reopened via `dir_fd`
    with `O_NOFOLLOW | O_NONBLOCK` and its `(st_dev, st_ino)` + owner are verified against the
    staged fd before setting `FS_IMMUTABLE_FL`.

Usage:
  cc-safe-write.py <src_file> <base_dir> <rel_dst> <octal_mode> <uid>:<gid>
                   [--dir-uid-gid <uid>:<gid>] [--dir-mode <octal>] [--immutable]
  cc-safe-write.py --unlink <base_dir> <rel_dst>
  cc-safe-write.py --read-root-owned <base_dir> <rel_dst>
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


def get_immutable_fd(fd: int) -> bool:
    if not sys.platform.startswith("linux"):
        return False
    buf = bytearray(8)
    try:
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
    except OSError as exc:
        if exc.errno in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL):
            return False
        raise
    flags = struct.unpack_from("i", buf, 0)[0]
    return bool(flags & FS_IMMUTABLE_FL)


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


def _split_rel(rel_dst: str) -> list[str]:
    parts = [p for p in rel_dst.split("/") if p]
    if not parts or rel_dst.startswith("/") or any(p in (".", "..") for p in parts):
        raise ValueError(f"Unsafe relative destination path: {rel_dst!r}")
    return parts


def _open_existing_reg_nonblock(dst_name: str, dir_fd: int) -> tuple[int | None, str]:
    """Return `(fd, kind)` where kind is 'none' | 'reg' | 'unlinkable' | 'dir' without blocking on FIFOs."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(dst_name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, "none"
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENXIO, getattr(errno, "EOPNOTSUPP", -1), getattr(errno, "EMLINK", -1)):
            return None, "unlinkable"
        raise
    try:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode):
            return fd, "reg"
        os.close(fd)
        if stat.S_ISDIR(st.st_mode):
            return None, "dir"
        # User-planted FIFO, socket, or special file — unlinkable without opening/blocking
        return None, "unlinkable"
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def safe_read_root_owned(base_dir: str, rel_dst: str, max_bytes: int = 2 * 1024 * 1024) -> bytes | None:
    """Safely read a regular root-owned file via O_NOFOLLOW + dir_fd without ever blocking on FIFOs."""
    parts = _split_rel(rel_dst)
    try:
        cur_fd = open_dir_nofollow(base_dir)
    except OSError:
        return None
    try:
        for seg in parts[:-1]:
            try:
                next_fd = open_dir_nofollow(seg, dir_fd=cur_fd)
            except OSError:
                return None
            os.close(cur_fd)
            cur_fd = next_fd

        dst_name = parts[-1]
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(dst_name, flags, dir_fd=cur_fd)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            if os.geteuid() == 0 and st.st_uid != 0:
                return None
            chunks = bytearray()
            while len(chunks) <= max_bytes:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.extend(chunk)
            if len(chunks) > max_bytes:
                return None
            return bytes(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(cur_fd)


def safe_unlink(base_dir: str, rel_dst: str) -> None:
    parts = _split_rel(rel_dst)
    try:
        cur_fd = open_dir_nofollow(base_dir)
    except FileNotFoundError:
        return
    try:
        for seg in parts[:-1]:
            try:
                next_fd = open_dir_nofollow(seg, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                    return
                raise
            os.close(cur_fd)
            cur_fd = next_fd

        dst_name = parts[-1]
        old_fd, kind = _open_existing_reg_nonblock(dst_name, cur_fd)
        if kind == "unlinkable":
            try:
                os.unlink(dst_name, dir_fd=cur_fd)
            except FileNotFoundError:
                pass
            return
        if kind == "dir":
            try:
                os.rmdir(dst_name, dir_fd=cur_fd)
            except OSError:
                quar = f".quarantine-{dst_name}-{secrets.token_hex(4)}"
                os.rename(dst_name, quar, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            return
        if old_fd is None:
            return
        try:
            set_immutable_fd(old_fd, False)
            try:
                os.unlink(dst_name, dir_fd=cur_fd)
            except FileNotFoundError:
                pass
        finally:
            os.close(old_fd)
    finally:
        os.close(cur_fd)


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
    parts = _split_rel(rel_dst)
    with open(src_file, "rb") as sf:
        payload = sf.read()

    # Traverse every component from base_dir using O_NOFOLLOW + dir_fd
    cur_fd = open_dir_nofollow(base_dir)
    try:
        for seg in parts[:-1]:
            try:
                next_fd = open_dir_nofollow(seg, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    # Self-heal user-planted symlink, regular file, FIFO, or socket blocking parent dir
                    try:
                        os.unlink(seg, dir_fd=cur_fd)
                    except OSError:
                        quar = f".quarantine-{seg}-{secrets.token_hex(4)}"
                        os.rename(seg, quar, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
                    os.mkdir(seg, dir_mode, dir_fd=cur_fd)
                    next_fd = open_dir_nofollow(seg, dir_fd=cur_fd)
                    if dir_uid_gid is not None and os.geteuid() == 0:
                        os.fchown(next_fd, dir_uid_gid[0], dir_uid_gid[1])
                    os.fchmod(next_fd, dir_mode)
                elif exc.errno == errno.ENOENT:
                    os.mkdir(seg, dir_mode, dir_fd=cur_fd)
                    next_fd = open_dir_nofollow(seg, dir_fd=cur_fd)
                    if dir_uid_gid is not None and os.geteuid() == 0:
                        os.fchown(next_fd, dir_uid_gid[0], dir_uid_gid[1])
                    os.fchmod(next_fd, dir_mode)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd

        dst_name = parts[-1]
        # 1. Stage, chmod, chown, and fsync the new file BEFORE modifying the old file's immutable bit
        tmp_name = f".{dst_name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        tmp_fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=cur_fd,
        )
        old_fd: int | None = None
        old_was_immutable = False
        replaced = False
        try:
            view = memoryview(payload)
            while view:
                n = os.write(tmp_fd, view)
                view = view[n:]
            os.fchmod(tmp_fd, mode)
            if os.geteuid() == 0:
                os.fchown(tmp_fd, uid, gid)
            os.fsync(tmp_fd)
            tmp_st = os.fstat(tmp_fd)

            # 2. Inspect existing destination without blocking on FIFOs and clear immutable only right before swap
            old_fd, kind = _open_existing_reg_nonblock(dst_name, cur_fd)
            if kind == "unlinkable":
                os.unlink(dst_name, dir_fd=cur_fd)
            elif kind == "dir":
                quar = f".quarantine-{dst_name}-{secrets.token_hex(4)}"
                os.rename(dst_name, quar, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            elif old_fd is not None:
                old_was_immutable = get_immutable_fd(old_fd)
                if old_was_immutable:
                    set_immutable_fd(old_fd, False)

            # 3. Atomic replace inside dir_fd, then verify inode/device/owner on a fresh O_NOFOLLOW reopen
            os.replace(tmp_name, dst_name, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            replaced = True

            verify_fd = os.open(
                dst_name,
                os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
                dir_fd=cur_fd,
            )
            try:
                v_st = os.fstat(verify_fd)
                if (
                    not stat.S_ISREG(v_st.st_mode)
                    or v_st.st_dev != tmp_st.st_dev
                    or v_st.st_ino != tmp_st.st_ino
                    or (os.geteuid() == 0 and (v_st.st_uid != uid or v_st.st_gid != gid))
                ):
                    raise RuntimeError(f"Concurrent swap detected on destination: {rel_dst}")
                if immutable:
                    set_immutable_fd(verify_fd, True)
            finally:
                os.close(verify_fd)
        except Exception:
            if not replaced:
                try:
                    os.unlink(tmp_name, dir_fd=cur_fd)
                except OSError:
                    pass
                if old_fd is not None and old_was_immutable:
                    try:
                        set_immutable_fd(old_fd, True)
                    except OSError:
                        pass
            else:
                try:
                    os.unlink(dst_name, dir_fd=cur_fd)
                except OSError:
                    pass
            raise
        finally:
            if old_fd is not None:
                try:
                    os.close(old_fd)
                except OSError:
                    pass
            os.close(tmp_fd)
    finally:
        os.close(cur_fd)


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 3 and args[0] == "--unlink":
        try:
            safe_unlink(args[1], args[2])
        except Exception as exc:
            print(f"cc-safe-write unlink error: {exc}", file=sys.stderr)
            return 1
        return 0

    if len(args) == 3 and args[0] == "--read-root-owned":
        data = safe_read_root_owned(args[1], args[2])
        if data is None:
            return 1
        sys.stdout.buffer.write(data)
        return 0

    if len(args) < 5:
        print(
            "Usage: cc-safe-write.py <src_file> <base_dir> <rel_dst> <octal_mode> <uid>:<gid> "
            "[--dir-uid-gid <uid>:<gid>] [--dir-mode <octal>] [--immutable]\n"
            "       cc-safe-write.py --unlink <base_dir> <rel_dst>\n"
            "       cc-safe-write.py --read-root-owned <base_dir> <rel_dst>",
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
