if not __debug__:
    raise SystemExit("Verification required")
"""In-namespace verifier for AX-V1-TRANSPORT-STAGE-B2 bounded synthetic HTTPS confined execution."""
import os
import resource
import runpy
import shutil
import subprocess
import sys
from pathlib import Path as P

MISSION_ID = "AX-V1-TRANSPORT-STAGE-B2"
ORIGIN = "https://127.0.0.1:48171"

ALLOWED_ENV_KEYS = (
    "PATH",
    "HOME",
    "USER",
    "DISPLAY",
    "XAUTHORITY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "LANG",
    "LC_ALL",
    "TZ",
    "NO_AT_BRIDGE",
    "LIBGL_ALWAYS_SOFTWARE",
    "GSETTINGS_BACKEND",
    "GIO_USE_VFS",
)
PROHIBITED_ENV_KEYS = (
    "DBUS_SESSION_BUS_ADDRESS",
    "SSH_AUTH_SOCK",
    "JAVA_TOOL_OPTIONS",
    "CLASSPATH",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
)


def build_sanitized_env(raw_env=None):
    """Builds an explicit sanitized JVM subprocess environment compatible with private display and V1OperationalGrant."""
    src = os.environ if raw_env is None else raw_env
    env = {k: src[k] for k in ALLOWED_ENV_KEYS if k in src and src[k]}
    if "XAUTHORITY" in env and not env["XAUTHORITY"].startswith(("/tmp/", "/run/private/", "/home/lab/")):
        raise PermissionError(f"Unsafe XAUTHORITY path refused: {env['XAUTHORITY']}")
    for forbidden in PROHIBITED_ENV_KEYS:
        assert forbidden not in env, forbidden
    return env


def run_supervisor(
    mode,
    *,
    gate_fn=None,
    raw_env=None,
    run_path_fn=runpy.run_path,
    subprocess_run=subprocess.run,
    statvfs_fn=os.statvfs,
    readlink_fn=os.readlink,
    getrlimit_fn=resource.getrlimit,
    root_dir=P("/"),
):
    assert mode in ("preflight", "qualify")

    def rp(n):
        rel = n.lstrip("/")
        return root_dir / rel

    def read(n):
        return rp(n).read_text().strip()

    if gate_fn is None:
        gate_fn = run_path_fn(str(rp("/lab/restrictions.py")))["gate"]

    assert readlink_fn(str(rp("/proc/self/ns/net"))) != read("/gate/parent")
    assert read("/proc/net/dev").count(":") == 1 and "lo:" in read("/proc/net/dev")
    assert len(read("/proc/net/route").splitlines()) == 1
    assert not any(rp(n).exists() for n in ("/run/user", "/run/dbus", "/etc/resolv.conf", "/mnt", "/sys"))
    assert all(statvfs_fn(str(rp(n))).f_flag & os.ST_RDONLY for n in ("/", "/usr", "/runtime", "/v1-lib", "/lab", "/dev"))
    nofile_limits = getrlimit_fn(resource.RLIMIT_NOFILE)
    assert nofile_limits == (256, 256)
    assert "CapEff:\t0000000000000000" in read("/proc/self/status")
    for key, v in [("memory.max", "1073741824"), ("memory.swap.max", "0"), ("pids.max", "192"), ("cpu.max", "200000 100000")]:
        assert read("/gate/" + key) == v

    env = build_sanitized_env(raw_env)

    runtime_cp = (
        "/runtime:"
        "/v1-lib/bcpkix-jdk18on-1.87.jar:"
        "/v1-lib/bcprov-jdk18on-1.87.jar:"
        "/v1-lib/bcutil-jdk18on-1.87.jar:"
        "/v1-lib/dec-0.1.2.jar"
    )
    base_jvm_flags = [
        "java", "-Xmx512m", "-Xss512k", "-XX:ActiveProcessorCount=2", "-XX:+DisableAttachMechanism",
        "-XX:-UsePerfData", "-Djava.net.preferIPv4Stack=true", "-Djdk.net.hosts.file=/etc/hosts",
        "-Djava.io.tmpdir=/tmp", "-Duser.home=/home/lab",
        "-Dopensuite.test.inMemorySettings=true",
        "-Djava.util.prefs.PreferencesFactory=opensuite.ui.PreviewPreferences",
        "-Dopensuite.fontSize=13",
    ]
    java = base_jvm_flags + ["-cp", runtime_cp]
    qualify_java = base_jvm_flags + ["-cp", "/harness:" + runtime_cp]
    main_class = "opensuite.v1.V1OperationalEntryPoint"
    controls_class = "opensuite.v1.V1StageB2Controls"
    origin = ORIGIN

    assert len(read("/proc/net/tcp6").splitlines()) == 1
    assert len(read("/proc/net/tcp").splitlines()) == 1

    try:
        if mode == "preflight":
            for role in ("app", "observer"):
                r = subprocess_run(
                    [sys.executable, "-IB", "-c", "import runpy,sys;print(runpy.run_path('/lab/restrictions.py')['gate'](sys.argv[1]))", role],
                    env=env,
                    stdout=subprocess.PIPE,
                    check=True,
                    timeout=4,
                )
                print("FILTER", role, "LANDLOCK_ABI", int(r.stdout), flush=True)
            print("OFFLINE LANDLOCK_ABI", gate_fn("offline"), flush=True)
            for args in [
                [],
                [origin],
                ["http://127.0.0.1:48171"],
                ["https://localhost:48171"],
                ["https://127.0.0.1:48172"],
            ]:
                r = subprocess_run(
                    java + [main_class] + args,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=8,
                )
                assert r.returncode != 0 and b"SecurityException" in r.stderr, r.stderr[:220]
                print("COLD_REFUSED", len(args), r.returncode, flush=True)
            assert len(read("/proc/net/tcp").splitlines()) == 1
            print(
                f"PREFLIGHT_PASS no_tcp=true rlimit_nofile={nofile_limits[0]}:{nofile_limits[1]} fd_exhaustion_tested=false",
                flush=True,
            )
        else:
            approval_path = rp("/gate/approval")
            fixture_ca_path = rp("/gate/fixture-ca.pem")
            fixture_srv_pem = rp("/gate/fixture-server.pem")
            fixture_srv_key = rp("/gate/fixture-server.key")
            assert approval_path.stat().st_mode & 0o777 == 0o400
            assert statvfs_fn(str(approval_path)).f_flag & os.ST_RDONLY
            assert fixture_ca_path.is_file() and (statvfs_fn(str(fixture_ca_path)).f_flag & os.ST_RDONLY)
            assert fixture_srv_pem.is_file() and (statvfs_fn(str(fixture_srv_pem)).f_flag & os.ST_RDONLY)
            assert fixture_srv_key.is_file() and (statvfs_fn(str(fixture_srv_key)).f_flag & os.ST_RDONLY)
            assert rp("/harness").is_dir() and (statvfs_fn(str(rp("/harness"))).f_flag & os.ST_RDONLY)
            approval_lines = approval_path.read_text().splitlines()
            assert len(approval_lines) == 5
            assert approval_lines[0] == MISSION_ID
            assert approval_lines[1] == origin
            assert approval_lines[2] == read("/gate/runtime-manifest.sha256")
            assert approval_lines[3].strip()
            assert len(approval_lines[4].strip()) == 64
            qualify_globals = {
                "mode": mode,
                "gate": gate_fn,
                "env": env,
                "qualify_java": qualify_java,
                "controls_class": controls_class,
                "origin": origin,
                "expected_fixture_ca_sha256": approval_lines[4].strip(),
            }
            result_ns = run_path_fn(str(rp("/lab/qualify_fixture.py")), init_globals=qualify_globals, run_name="__main__")
            assert result_ns.get("QUALIFY_COMPLETED") is True, "qualify_fixture did not complete"

        ca_root = rp("/tmp/v1-ca")
        if ca_root.exists():
            assert not any(ca_root.rglob("*")), f"Disposable CA material survived teardown: {list(ca_root.rglob('*'))}"
        print("DISPOSABLE_CA_EMPTY", flush=True)
    finally:
        home_lab = rp("/home/lab")
        if home_lab.exists():
            for item in home_lab.iterdir():
                if item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)
                else:
                    item.unlink()
            assert not list(home_lab.iterdir())
        print("DISPOSABLE_HOME_EMPTY", flush=True)


if __name__ == "__main__":
    assert len(sys.argv) == 2 and sys.argv[1] in ("preflight", "qualify")
    run_supervisor(sys.argv[1])
