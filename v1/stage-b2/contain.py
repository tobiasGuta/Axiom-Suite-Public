if not __debug__:
    raise SystemExit("Verification required")
"""Outer supervisor for AX-V1-TRANSPORT-STAGE-B2 bounded synthetic HTTPS confined execution."""
import base64
import fcntl
import hashlib
import os
import re
import resource
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path as P

MISSION_ID = "AX-V1-TRANSPORT-STAGE-B2"
ORIGIN = "https://127.0.0.1:48171"
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_JARS = (
    "lib/bcpkix-jdk18on-1.87.jar",
    "lib/bcprov-jdk18on-1.87.jar",
    "lib/bcutil-jdk18on-1.87.jar",
    "lib/dec-0.1.2.jar",
)
HARNESS_SCRIPTS = (
    "contain.py",
    "restrictions.py",
    "supervisor.py",
    "qualify_fixture.py",
    "v1-desktop.sh",
    "launch.sh",
)
MAX_LOG_LINES = 800
MAX_LINE_BYTES = 4096
MAX_IMAGE_LINE_BYTES = 2 << 20
CONTAINER_ENV = {
    "PATH": "/usr/lib/jvm/java-25-openjdk/bin:/usr/bin",
    "HOME": "/home/lab",
    "USER": "lab",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
    "XDG_RUNTIME_DIR": "/run/private",
    "GSETTINGS_BACKEND": "memory",
    "LIBGL_ALWAYS_SOFTWARE": "1",
    "NO_AT_BRIDGE": "1",
    "GIO_USE_VFS": "local",
    "XWAYLAND_NO_GLAMOR": "1",
    "__EGL_VENDOR_LIBRARY_FILENAMES": "/usr/share/glvnd/egl_vendor.d/50_mesa.json",
}
EXPECTED_SCREENSHOTS = {
    "01-boundaries",
    "02-site-map",
    "03-history",
    "04-repeater",
    "05-appearance",
    "01-boundaries-wide",
    "02-site-map-wide",
    "03-history-wide",
    "04-repeater-wide",
    "05-appearance-wide",
}


def sha256_file(path: P) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_pem_certificate_pin(pem_path: P, expected_ca_sha256: str) -> str:
    assert SHA256_RE.match(expected_ca_sha256), expected_ca_sha256
    assert pem_path.is_file() and not pem_path.is_symlink(), pem_path
    st = pem_path.stat(follow_symlinks=False)
    assert st.st_uid == os.getuid() and st.st_nlink == 1
    if (st.st_mode & 0o022) != 0:
        raise PermissionError(f"Fixture CA PEM must not be group/world-writable: {pem_path}")
    raw_text = pem_path.read_text(encoding="ascii")
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    assert raw_text.count(begin) == 1 and raw_text.count(end) == 1, "PEM must contain exactly one certificate"
    i0 = raw_text.index(begin) + len(begin)
    i1 = raw_text.index(end, i0)
    b64 = "".join(raw_text[i0:i1].split())
    der = base64.b64decode(b64, validate=True)
    actual = hashlib.sha256(der).hexdigest()
    assert actual == expected_ca_sha256, (actual, expected_ca_sha256)
    return actual


def verify_manifest_dir(root_dir: P, manifest_file: P, ignore_names=()):
    assert root_dir.is_dir() and not root_dir.is_symlink(), root_dir
    assert manifest_file.is_file() and not manifest_file.is_symlink(), manifest_file
    assert not any(f.is_symlink() for f in root_dir.rglob("*")), root_dir
    pins = {}
    for line in manifest_file.read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        digest, rel = line.split("  ", 1)
        assert P(rel).name not in ignore_names, f"Ignored marker must not appear in {manifest_file.name}: {rel}"
        pins[root_dir / rel] = digest
    actual = {
        p: sha256_file(p)
        for p in root_dir.rglob("*")
        if p.is_file() and p.name not in ignore_names
    }
    assert pins == actual and len(pins) > 0, (len(pins), len(actual))
    return sha256_file(manifest_file)


def verify_runtime_marker(runtime_dir: P):
    marker = runtime_dir / ".ax-v1-runtime-dir"
    if marker.exists() or marker.is_symlink():
        assert marker.is_file() and not marker.is_symlink(), marker
        assert marker.read_text(encoding="utf-8") == "AX-V1-TRANSPORT-01 closed-world runtime output\n", marker
        return sha256_file(marker)
    return ""


def verify_dependency_pins(lib_dir: P, pins_file: P):
    assert lib_dir.is_dir() and not lib_dir.is_symlink(), lib_dir
    assert pins_file.is_file() and not pins_file.is_symlink(), pins_file
    assert not any(f.is_symlink() for f in lib_dir.iterdir()), lib_dir
    actual_names = sorted(p.name for p in lib_dir.iterdir() if p.is_file())
    expected_names = sorted(P(j).name for j in EXPECTED_JARS)
    assert actual_names == expected_names, (actual_names, expected_names)
    expected_hashes = {}
    for line in pins_file.read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        digest, rel = line.split("  ", 1)
        assert rel in EXPECTED_JARS, rel
        expected_hashes[P(rel).name] = digest
    assert set(expected_hashes.keys()) == set(expected_names)
    for name in expected_names:
        assert sha256_file(lib_dir / name) == expected_hashes[name], name
    return sha256_file(pins_file)


def compute_runtime_inputs_digest(stage_scripts_dir: P, stage_root: P, include_harness: bool) -> str:
    files = [stage_scripts_dir / name for name in HARNESS_SCRIPTS]
    for f in files:
        assert f.is_file() and not f.is_symlink(), f
    files.extend([stage_root / "v1-runtime.sha256", stage_root / "lib-pins.sha256"])
    if include_harness or (stage_root / "harness.sha256").exists():
        assert (stage_root / "harness.sha256").is_file() and not (stage_root / "harness.sha256").is_symlink()
        files.append(stage_root / "harness.sha256")
    return hashlib.sha256(b"".join(hashlib.sha256(p.read_bytes()).digest() for p in files)).hexdigest()


def parse_and_verify_approval(grant_path: P, expected_runtime_hash: str, fixture_ca_pem_path: P):
    assert grant_path.is_file() and not grant_path.is_symlink(), grant_path
    st = grant_path.stat(follow_symlinks=False)
    assert st.st_uid == os.getuid() and st.st_nlink == 1
    assert stat.S_IMODE(st.st_mode) == 0o400
    raw = grant_path.read_bytes()
    text = raw.decode("ascii")
    assert text.endswith("\n"), "approval missing trailing newline"
    lines = text[:-1].split("\n")
    assert len(lines) == 5, f"Stage B-2 requires 5-line approval, got {len(lines)}"
    assert lines[0] == MISSION_ID, lines[0]
    assert lines[1] == ORIGIN, lines[1]
    assert lines[2] == expected_runtime_hash, (lines[2], expected_runtime_hash)
    session_id = lines[3]
    assert SESSION_ID_RE.match(session_id), session_id
    fixture_ca_sha256 = lines[4]
    verify_pem_certificate_pin(fixture_ca_pem_path, fixture_ca_sha256)
    return hashlib.sha256(raw).hexdigest(), session_id, fixture_ca_sha256


def enforce_single_use_grant_anti_replay(
    ledger_path: P, approval_sha256: str, session_id: str, runtime_inputs_digest: str
):
    """Supervisor-level atomic single-use grant consumption preventing cross-attempt replay."""
    assert not ledger_path.is_symlink(), ledger_path
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(ledger_path, flags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        st = os.fstat(fd)
        assert stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
        os.fchmod(fd, 0o600)
        os.lseek(fd, 0, os.SEEK_SET)
        content = os.read(fd, 1 << 20).decode("utf-8")
        for line in content.splitlines():
            if not line.strip():
                continue
            parts = line.split("  ")
            assert len(parts) >= 2, line
            used_hash, used_session = parts[0], parts[1]
            if used_hash == approval_sha256 or used_session == session_id:
                raise PermissionError(
                    f"Replay of previously consumed operational grant/session refused: {session_id}"
                )
        entry = f"{approval_sha256}  {session_id}  {runtime_inputs_digest}\n".encode("utf-8")
        os.lseek(fd, 0, os.SEEK_END)
        written = os.write(fd, entry)
        assert written == len(entry)
        os.fsync(fd)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def drain_bounded_child_output(child, screenshots_dir: P | None, mode: str, expected_names=None):
    """Drains child output line-by-line with strict byte/line budgets to prevent pipe deadlock."""
    remaining = set(expected_names) if expected_names is not None else set(EXPECTED_SCREENSHOTS)
    lines_seen = 0
    captured = {}
    while True:
        line = child.stdout.readline(MAX_IMAGE_LINE_BYTES)
        if not line:
            break
        lines_seen += 1
        if lines_seen > MAX_LOG_LINES:
            raise RuntimeError(f"Child log line budget exceeded ({MAX_LOG_LINES})")
        if not line.endswith(b"\n"):
            raise RuntimeError("Child emitted unterminated or oversized output line")
        if line.startswith(b"IMAGE "):
            parts = line.strip().split(b" ")
            assert len(parts) == 3
            name = parts[1].decode("ascii")
            payload = parts[2]
            if mode == "qualify":
                assert name in remaining, name
                remaining.remove(name)
            else:
                raise RuntimeError(f"Unexpected IMAGE frame in {mode} mode: {name}")
            content = base64.b64decode(payload, validate=True)
            assert len(content) <= (2 << 20)
            assert content[:8] == b"\x89PNG\r\n\x1a\n"
            expected_dim = (1920, 1080) if name.endswith("-wide") else (1366, 768)
            assert struct.unpack(">II", content[16:24]) == expected_dim
            if screenshots_dir is not None:
                screenshots_dir.mkdir(mode=0o700, exist_ok=True)
                with (screenshots_dir / (name + ".png")).open("xb") as f:
                    f.write(content)
            captured[name] = len(content)
            print("CAPTURED", name, len(content), flush=True)
        else:
            if len(line) > MAX_LINE_BYTES:
                raise RuntimeError(f"Child non-image line exceeded {MAX_LINE_BYTES} bytes: {len(line)}")
            print(line.decode("utf-8", errors="replace").rstrip("\r\n"), flush=True)
    return lines_seen, captured, remaining


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    assert len(argv) == 1 and argv[0] in ("preflight", "qualify")
    mode = argv[0]

    op_dir = P.cwd()
    stage_root = op_dir.parent
    scripts_dir = P(__file__).resolve().parent
    assert op_dir == stage_root / "operation"
    assert op_dir.stat().st_uid == os.getuid() and stat.S_IMODE(op_dir.stat().st_mode) == 0o700
    assert os.uname().machine == "x86_64"
    assert P("/sys/fs/selinux/enforce").read_text().strip() == "1"

    runtime_dir = stage_root / "v1-runtime"
    lib_dir = stage_root / "lib"
    harness_dir = stage_root / "harness"

    verify_runtime_marker(runtime_dir)
    runtime_manifest_hash = verify_manifest_dir(
        runtime_dir, stage_root / "v1-runtime.sha256", ignore_names=(".ax-v1-runtime-dir",)
    )
    verify_dependency_pins(lib_dir, stage_root / "lib-pins.sha256")
    if mode == "qualify":
        verify_manifest_dir(harness_dir, stage_root / "harness.sha256")
    elif (stage_root / "harness.sha256").exists():
        verify_manifest_dir(harness_dir, stage_root / "harness.sha256")

    digest = compute_runtime_inputs_digest(scripts_dir, stage_root, include_harness=(mode == "qualify"))
    print("RUNTIME_INPUTS", digest, flush=True)

    fixture_ca_pem = op_dir / "fixture-ca.pem"
    fixture_server_pem = op_dir / "fixture-server.pem"
    fixture_server_key = op_dir / "fixture-server.key"
    if mode == "qualify":
        grant = op_dir / "approval"
        approval_sha256, session_id, fixture_ca_sha256 = parse_and_verify_approval(
            grant, runtime_manifest_hash, fixture_ca_pem
        )
        for path, require_0400 in ((fixture_server_pem, False), (fixture_server_key, True)):
            assert path.is_file() and not path.is_symlink(), path
            st_f = path.stat(follow_symlinks=False)
            assert st_f.st_uid == os.getuid() and st_f.st_nlink == 1
            if require_0400:
                assert stat.S_IMODE(st_f.st_mode) == 0o400, path
            elif (st_f.st_mode & 0o022) != 0:
                raise PermissionError(f"Fixture server cert must not be group/world-writable: {path}")
        print("PINNED_FIXTURE_CA", fixture_ca_sha256, flush=True)
        record = (op_dir / "ready.log").read_text(encoding="utf-8")
        assert "PREFLIGHT_PASS" in record and ("RUNTIME_INPUTS " + digest) in record and "CONTAINER_EXIT_OK" in record
        enforce_single_use_grant_anti_replay(op_dir / "consumed-grants.sha256", approval_sha256, session_id, digest)

    cg = P("/sys/fs/cgroup" + P("/proc/self/cgroup").read_text().strip().split("::")[1])
    for key, v in [("memory.max", "1073741824"), ("memory.swap.max", "0"), ("pids.max", "192"), ("cpu.max", "200000 100000")]:
        assert (cg / key).read_text().strip() == v

    assert P(CONTAINER_ENV["__EGL_VENDOR_LIBRARY_FILENAMES"]).is_file(), CONTAINER_ENV["__EGL_VENDOR_LIBRARY_FILENAMES"]
    args = [
        "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--assert-userns-disabled",
        "--cap-drop", "ALL", "--new-session", "--die-with-parent", "--clearenv",
    ]
    for k, v in CONTAINER_ENV.items():
        args += ["--setenv", k, v]

    def bind(p, t):
        assert p.exists() and p.resolve() == p.absolute(), p
        args.extend(["--ro-bind", str(p.absolute()), t])

    def data(text, name):
        fd = os.memfd_create("v1b2", 0)
        os.write(fd, text.encode())
        os.lseek(fd, 0, 0)
        args.extend(["--ro-bind-data", str(fd), name])

    for n in ("/usr", "/etc/fonts", "/etc/java", "/etc/crypto-policies", "/etc/ld.so.cache"):
        bind(P(n), n)
    for n in ["lib", "lib64", "bin"]:
        args += ["--symlink", "usr/" + n, "/" + n]
    data("lab:x:%s:%s::/home/lab:/bin/false\n" % (os.getuid(), os.getgid()), "/etc/passwd")
    data("lab:x:%s:\n" % os.getgid(), "/etc/group")
    data("127.0.0.1 localhost\n", "/etc/hosts")
    data("hosts: files\npasswd: files\ngroup: files\n", "/etc/nsswitch.conf")
    args += ["--proc", "/proc", "--dev", "/dev"]
    for n, size in [("home", 16), ("tmp", 96), ("run", 32), ("var", 8), ("dev/shm", 32), ("quota", 1)]:
        args += ["--size", str(size << 20), "--tmpfs", "/" + n]
    args += ["--dir", "/home/lab", "--dir", "/run/private", "--dir", "/var/tmp", "--dir", "/tmp/v1-ca"]
    for key in ("memory.max", "memory.swap.max", "memory.current", "memory.peak", "cpu.max", "cpu.stat", "pids.max", "pids.peak"):
        bind(cg / key, "/gate/" + key)
    bind(runtime_dir, "/runtime")
    bind(lib_dir, "/v1-lib")
    if harness_dir.exists():
        bind(harness_dir, "/harness")
    for n in ("supervisor.py", "restrictions.py", "qualify_fixture.py", "v1-desktop.sh"):
        bind(scripts_dir / n, "/lab/" + n)
    data(runtime_manifest_hash + "\n", "/gate/runtime-manifest.sha256")
    data(digest + "\n", "/gate/runtime-inputs.sha256")
    if mode == "qualify":
        bind(grant, "/gate/approval")
        bind(fixture_ca_pem, "/gate/fixture-ca.pem")
        bind(fixture_server_pem, "/gate/fixture-server.pem")
        bind(fixture_server_key, "/gate/fixture-server.key")
    data("contained\n", "/gate/verified")
    data(os.readlink("/proc/self/ns/net"), "/gate/parent")
    args += ["--chdir", "/tmp", "--remount-ro", "/dev", "--remount-ro", "/", "--", "/usr/bin/bash", "/lab/v1-desktop.sh", mode]

    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 << 20, 8 << 20))

    start = time.monotonic()
    pass_fds = tuple(int(args[i + 1]) for i, x in enumerate(args) if x == "--ro-bind-data")
    child = subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        pass_fds=pass_fds,
        env={"PATH": "/usr/bin", "LC_ALL": "C"},
    )
    try:
        _, _, missing_screenshots = drain_bounded_child_output(
            child, op_dir / "screenshots" if mode == "qualify" else None, mode
        )
        rc = child.wait(timeout=5)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        for fd in pass_fds:
            try:
                os.close(fd)
            except OSError:
                pass
    print(
        "MEASURE elapsed_s",
        round(time.monotonic() - start, 3),
        "rc",
        rc,
        "peak_bytes",
        (cg / "memory.peak").read_text().strip(),
        "peak_tasks",
        (cg / "pids.peak").read_text().strip(),
        flush=True,
    )
    assert rc == 0
    if mode == "qualify" and missing_screenshots:
        raise AssertionError(f"Missing expected screenshots: {sorted(missing_screenshots)}")
    print("CONTAINER_EXIT_OK", flush=True)


if __name__ == "__main__":
    main()
