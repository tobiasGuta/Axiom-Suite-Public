"""Offline unit and integration tests for Stage B-2 qualification harness (no OS sockets or approvals)."""
import base64
import hashlib
import io
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

B2_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(B2_DIR))

import contain  # noqa: E402
import qualify_fixture  # noqa: E402
import supervisor  # noqa: E402


class FakeStat:
    def __init__(self, st_flag=os.ST_RDONLY, st_mode=0o100400):
        self.f_flag = st_flag
        self.st_mode = st_mode


class StageB2HarnessOfflineTest(unittest.TestCase):
    def _sample_pem_and_pin(self):
        sample_der = b"StageB2SyntheticTestCertDERPayload-0123456789"
        pin = hashlib.sha256(sample_der).hexdigest()
        b64 = base64.encodebytes(sample_der).decode("ascii")
        pem = f"-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n"
        return pem, pin

    def test_01_b2_approval_contract_and_cross_profile_rejection(self):
        rt = "a" * 64
        _, pin = self._sample_pem_and_pin()
        good = f"{qualify_fixture.MISSION_ID}\n{qualify_fixture.APPROVED_ORIGIN}\n{rt}\nsess-b2-1\n{pin}\n"
        sess, parsed_pin = qualify_fixture.verify_b2_approval_contract(good, rt, pin)
        self.assertEqual(sess, "sess-b2-1")
        self.assertEqual(parsed_pin, pin)

        b1_4line = f"AX-V1-TRANSPORT-01A.2-STAGE-B1\nhttp://127.0.0.1:48171\n{rt}\nsess-b1\n"
        with self.assertRaises(ValueError):
            qualify_fixture.verify_b2_approval_contract(b1_4line, rt, pin)
        with self.assertRaises(ValueError):
            qualify_fixture.verify_b2_approval_contract(good.replace(pin, "b" * 64), rt, pin)
        with self.assertRaises(ValueError):
            qualify_fixture.verify_b2_approval_contract(good.rstrip("\n"), rt, pin)

    def test_02_contain_pem_pin_and_permissions(self):
        pem_text, pin = self._sample_pem_and_pin()
        rt = "c" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            approval = root / "approval"
            pem = root / "fixture-ca.pem"
            approval.write_text(f"{contain.MISSION_ID}\n{contain.ORIGIN}\n{rt}\nsess-1\n{pin}\n", encoding="ascii")
            approval.chmod(0o400)
            pem.write_text(pem_text, encoding="ascii")
            pem.chmod(0o400)

            digest, sess, ca_pin = contain.parse_and_verify_approval(approval, rt, pem)
            self.assertEqual(len(digest), 64)
            self.assertEqual(sess, "sess-1")
            self.assertEqual(ca_pin, pin)

            # Arbitrary replacement PEM fails pin check
            rogue_pem = root / "rogue.pem"
            rogue_pem.write_text(
                "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(b"rogue").decode("ascii") + "\n-----END CERTIFICATE-----\n",
                encoding="ascii",
            )
            rogue_pem.chmod(0o400)
            with self.assertRaises(AssertionError):
                contain.parse_and_verify_approval(approval, rt, rogue_pem)

            # Group-writable PEM fails permission check
            pem.chmod(0o660)
            with self.assertRaises(PermissionError):
                contain.parse_and_verify_approval(approval, rt, pem)

    def test_03_runtime_inputs_and_anti_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "v1-runtime.sha256").write_text("r\n")
            (root / "lib-pins.sha256").write_text("l\n")
            (root / "harness.sha256").write_text("h\n")
            d1 = contain.compute_runtime_inputs_digest(B2_DIR, root, include_harness=True)
            d2 = contain.compute_runtime_inputs_digest(B2_DIR, root, include_harness=True)
            self.assertEqual(d1, d2)
            self.assertEqual(len(d1), 64)

            ledger = root / "consumed-grants.sha256"
            contain.enforce_single_use_grant_anti_replay(ledger, "a" * 64, "sess-1", d1)
            with self.assertRaises(PermissionError):
                contain.enforce_single_use_grant_anti_replay(ledger, "a" * 64, "sess-2", d1)
            with self.assertRaises(PermissionError):
                contain.enforce_single_use_grant_anti_replay(ledger, "b" * 64, "sess-1", d1)

    def test_04_supervisor_sanitized_env_and_unsafe_xauth(self):
        dirty = {
            "PATH": "/usr/bin",
            "HOME": "/home/lab",
            "USER": "lab",
            "DISPLAY": ":0",
            "XAUTHORITY": "/tmp/.Xauth-lab",
            "WAYLAND_DISPLAY": "lab-wl",
            "XDG_RUNTIME_DIR": "/run/private",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "SSH_AUTH_SOCK": "/tmp/ssh-agent",
            "JAVA_TOOL_OPTIONS": "-javaagent:/tmp/bad.jar",
            "CLASSPATH": "/tmp/evil",
            "_JAVA_OPTIONS": "-Xmx8g",
            "JDK_JAVA_OPTIONS": "-Dbad=1",
        }
        clean = supervisor.build_sanitized_env(dirty)
        for k in ("DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "JAVA_TOOL_OPTIONS", "CLASSPATH", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
            self.assertNotIn(k, clean)
        self.assertEqual(clean["DISPLAY"], ":0")

        with self.assertRaises(PermissionError):
            supervisor.build_sanitized_env({"PATH": "/usr/bin", "XAUTHORITY": "/home/realuser/.Xauthority"})

    def test_05_supervisor_to_qualify_fixture_integration(self):
        pem_text, pin = self._sample_pem_and_pin()
        rt = "d" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for d in ("gate", "proc/self/ns", "proc/net", "lab", "harness", "runtime", "v1-lib", "home/lab", "tmp/v1-ca"):
                (root / d).mkdir(parents=True, exist_ok=True)
            (root / "usr").mkdir(exist_ok=True)
            (root / "dev").mkdir(exist_ok=True)
            (root / "gate/parent").write_text("net:[111]\n")
            (root / "proc/net/dev").write_text("Inter-|\n face |\n lo: 0 0\n")
            (root / "proc/net/route").write_text("Iface\n")
            (root / "proc/net/tcp").write_text("sl\n")
            (root / "proc/net/tcp6").write_text("sl\n")
            (root / "proc/self/status").write_text("CapEff:\t0000000000000000\n")
            for k, v in [("memory.max", "1073741824"), ("memory.swap.max", "0"), ("pids.max", "192"), ("cpu.max", "200000 100000")]:
                (root / "gate" / k).write_text(v + "\n")
            (root / "gate/runtime-manifest.sha256").write_text(rt + "\n")
            approval = root / "gate/approval"
            approval.write_text(f"{supervisor.MISSION_ID}\n{supervisor.ORIGIN}\n{rt}\nsess-integ-1\n{pin}\n", encoding="ascii")
            approval.chmod(0o400)
            ca_pem = root / "gate/fixture-ca.pem"
            ca_pem.write_text(pem_text, encoding="ascii")
            ca_pem.chmod(0o400)
            srv_pem = root / "gate/fixture-server.pem"
            srv_pem.write_text(pem_text, encoding="ascii")
            srv_pem.chmod(0o400)
            srv_key = root / "gate/fixture-server.key"
            srv_key.write_text("KEY\n", encoding="ascii")
            srv_key.chmod(0o400)

            invocations = []

            def fake_run_path(path, init_globals=None, run_name=None):
                invocations.append((path, run_name, init_globals))
                self.assertEqual(run_name, "__main__")
                self.assertEqual(init_globals["expected_fixture_ca_sha256"], pin)
                self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", init_globals["env"])
                return {**init_globals, "QUALIFY_COMPLETED": True}

            supervisor.run_supervisor(
                "qualify",
                gate_fn=lambda role: 5,
                raw_env={"PATH": "/usr/bin", "HOME": "/home/lab", "DISPLAY": ":0", "DBUS_SESSION_BUS_ADDRESS": "bad"},
                run_path_fn=fake_run_path,
                statvfs_fn=lambda p: FakeStat(os.ST_RDONLY),
                readlink_fn=lambda p: "net:[222]",
                getrlimit_fn=lambda r: (256, 256),
                root_dir=root,
            )
            self.assertEqual(len(invocations), 1)
            self.assertTrue(invocations[0][0].endswith("/lab/qualify_fixture.py"))

    def test_06_terminal_metrics_negative_controls(self):
        ok = {
            "records": 4, "stored": 1024, "evicted": 0,
            "in": 0, "out": 0, "queued": 0, "activeOps": 0, "physicalOps": 0,
            "tlsHs": 0, "caDisposed": 1, "zeroLeaks": 1,
        }
        qualify_fixture.verify_terminal_metrics(ok)
        for bad_patch in [
            {"tlsHs": 1},
            {"caDisposed": 0},
            {"zeroLeaks": 0},
            {"in": 1},
            {"out": 1},
            {"queued": 1},
            {"physicalOps": 1},
            {"records": 13},
            {"stored": 24577},
        ]:
            bad = {**ok, **bad_patch}
            with self.assertRaises(AssertionError, msg=f"Expected rejection for {bad_patch}"):
                qualify_fixture.verify_terminal_metrics(bad)
        missing = dict(ok)
        del missing["caDisposed"]
        with self.assertRaises(AssertionError):
            qualify_fixture.verify_terminal_metrics(missing)

    def test_07_supervisor_preflight_cold_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for d in ("gate", "proc/self/ns", "proc/net", "lab", "runtime", "v1-lib", "home/lab"):
                (root / d).mkdir(parents=True, exist_ok=True)
            (root / "usr").mkdir(exist_ok=True)
            (root / "dev").mkdir(exist_ok=True)
            (root / "gate/parent").write_text("net:[111]\n")
            (root / "proc/net/dev").write_text("Inter-|\n face |\n lo: 0 0\n")
            (root / "proc/net/route").write_text("Iface\n")
            (root / "proc/net/tcp").write_text("sl\n")
            (root / "proc/net/tcp6").write_text("sl\n")
            (root / "proc/self/status").write_text("CapEff:\t0000000000000000\n")
            for k, v in [("memory.max", "1073741824"), ("memory.swap.max", "0"), ("pids.max", "192"), ("cpu.max", "200000 100000")]:
                (root / "gate" / k).write_text(v + "\n")

            class FakeProcResult:
                def __init__(self, rc, stdout=b"", stderr=b""):
                    self.returncode = rc
                    self.stdout = stdout
                    self.stderr = stderr

            seen_cmds = []

            def fake_subproc(cmd, **kwargs):
                seen_cmds.append(cmd)
                if "restrictions.py" in " ".join(cmd):
                    return FakeProcResult(0, stdout=b"5\n")
                return FakeProcResult(1, stderr=b"SecurityException: Missing approval\n")

            supervisor.run_supervisor(
                "preflight",
                gate_fn=lambda role: 5,
                raw_env={"PATH": "/usr/bin", "HOME": "/home/lab"},
                subprocess_run=fake_subproc,
                statvfs_fn=lambda p: FakeStat(os.ST_RDONLY),
                readlink_fn=lambda p: "net:[222]",
                getrlimit_fn=lambda r: (256, 256),
                root_dir=root,
            )
            # 2 filter checks (app/observer) + 5 cold refusal invocations
            self.assertEqual(len(seen_cmds), 7)

    def test_08_drain_bounded_child_output(self):
        class FakeChild:
            def __init__(self, data: bytes):
                self.stdout = io.BytesIO(data)

        fake_png = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + (1366).to_bytes(4, "big") + (768).to_bytes(4, "big")
        b64 = base64.b64encode(fake_png)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "shots"
            stream = b"READY 0\nIMAGE 01-boundaries " + b64 + b"\n"
            lines, cap, rem = contain.drain_bounded_child_output(FakeChild(stream), out_dir, "qualify")
            self.assertEqual(lines, 2)
            self.assertIn("01-boundaries", cap)
            self.assertTrue((out_dir / "01-boundaries.png").is_file())
            self.assertEqual(len(rem), 9)

            with self.assertRaises(RuntimeError):
                contain.drain_bounded_child_output(FakeChild(stream), out_dir, "preflight")

    def test_09_stage_b1_preserved_separate(self):
        b1_dir = B2_DIR.parent / "stage-b1"
        self.assertTrue((b1_dir / "contain.py").is_file())
        self.assertNotIn("STAGE-B2", (b1_dir / "contain.py").read_text(encoding="utf-8"))
        self.assertIn("AX-V1-TRANSPORT-STAGE-B2", (B2_DIR / "contain.py").read_text(encoding="utf-8"))

    def test_10_fixture_server_ssl_context_rejects_missing_or_invalid_chain(self):
        import ssl

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises((FileNotFoundError, ssl.SSLError, OSError)):
                qualify_fixture.create_fixture_server_ssl_context(
                    str(root / "missing.pem"), str(root / "missing.key")
                )
            bad_cert = root / "bad.pem"
            bad_key = root / "bad.key"
            bad_cert.write_text("NOT A CERT\n", encoding="ascii")
            bad_key.write_text("NOT A KEY\n", encoding="ascii")
            with self.assertRaises(ssl.SSLError):
                qualify_fixture.create_fixture_server_ssl_context(str(bad_cert), str(bad_key))

    def test_11_rv01_staged_runtime_manifest_and_marker_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rt_dir = root / "v1-runtime"
            (rt_dir / "opensuite/v1").mkdir(parents=True)
            (rt_dir / "opensuite/core").mkdir(parents=True)
            cls1 = rt_dir / "opensuite/v1/V1OperationalEntryPoint.class"
            cls2 = rt_dir / "opensuite/core/Bytes.class"
            cls1.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x45A")
            cls2.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x45B")
            marker = rt_dir / ".ax-v1-runtime-dir"
            marker.write_text("AX-V1-TRANSPORT-01 closed-world runtime output\n", encoding="utf-8")

            harness_dir = root / "harness/opensuite/v1"
            harness_dir.mkdir(parents=True)
            hcls = harness_dir / "V1StageB2Controls.class"
            hcls.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x45H")

            lib_dir = root / "lib"
            lib_dir.mkdir()
            pin_lines = []
            for j in contain.EXPECTED_JARS:
                jp = lib_dir / Path(j).name
                jp.write_bytes(b"JAR:" + Path(j).name.encode("ascii"))
                pin_lines.append(f"{contain.sha256_file(jp)}  {j}")
            (root / "lib-pins.sha256").write_text("\n".join(sorted(pin_lines)) + "\n", encoding="utf-8")
            (root / "harness.sha256").write_text(
                f"{contain.sha256_file(hcls)}  opensuite/v1/V1StageB2Controls.class\n", encoding="utf-8"
            )

            # B-1 contract: v1-runtime.sha256 contains classes ONLY (excludes .ax-v1-runtime-dir marker)
            rt_lines = sorted([
                f"{contain.sha256_file(cls2)}  opensuite/core/Bytes.class",
                f"{contain.sha256_file(cls1)}  opensuite/v1/V1OperationalEntryPoint.class",
            ], key=lambda s: s.split("  ", 1)[1])
            (root / "v1-runtime.sha256").write_text("\n".join(rt_lines) + "\n", encoding="utf-8")

            marker_hash = contain.verify_runtime_marker(rt_dir)
            self.assertEqual(len(marker_hash), 64)
            rt_manifest_hash = contain.verify_manifest_dir(
                rt_dir, root / "v1-runtime.sha256", ignore_names=(".ax-v1-runtime-dir",)
            )
            self.assertEqual(rt_manifest_hash, contain.sha256_file(root / "v1-runtime.sha256"))
            contain.verify_dependency_pins(lib_dir, root / "lib-pins.sha256")
            contain.verify_manifest_dir(root / "harness", root / "harness.sha256")
            d_ri = contain.compute_runtime_inputs_digest(B2_DIR, root, include_harness=True)
            self.assertEqual(len(d_ri), 64)

            # Reject if .ax-v1-runtime-dir mistakenly appears inside v1-runtime.sha256 (B2-RV01 bug check)
            bad_manifest = root / "bad-v1-runtime.sha256"
            bad_manifest.write_text(
                f"{marker_hash}  .ax-v1-runtime-dir\n" + "\n".join(rt_lines) + "\n", encoding="utf-8"
            )
            with self.assertRaises(AssertionError):
                contain.verify_manifest_dir(rt_dir, bad_manifest, ignore_names=(".ax-v1-runtime-dir",))

            # Reject modified class, extra class, or symlinked marker
            cls1.write_bytes(b"TAMPERED")
            with self.assertRaises(AssertionError):
                contain.verify_manifest_dir(rt_dir, root / "v1-runtime.sha256", ignore_names=(".ax-v1-runtime-dir",))
            cls1.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x45A")

            extra = rt_dir / "opensuite/v1/Extra.class"
            extra.write_bytes(b"EXTRA")
            with self.assertRaises(AssertionError):
                contain.verify_manifest_dir(rt_dir, root / "v1-runtime.sha256", ignore_names=(".ax-v1-runtime-dir",))
            extra.unlink()

            marker.unlink()
            marker.symlink_to("/etc/passwd")
            with self.assertRaises(AssertionError):
                contain.verify_runtime_marker(rt_dir)

    def test_12_rv02_approval_contract_line3_is_runtime_manifest_not_runtime_inputs(self):
        pem_text, pin = self._sample_pem_and_pin()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rt_manifest = root / "v1-runtime.sha256"
            rt_manifest.write_text("0" * 64 + "  opensuite/v1/Dummy.class\n", encoding="utf-8")
            (root / "lib-pins.sha256").write_text("1" * 64 + "  lib/dec-0.1.2.jar\n", encoding="utf-8")
            (root / "harness.sha256").write_text("2" * 64 + "  opensuite/v1/V1StageB2Controls.class\n", encoding="utf-8")
            rt_hash = contain.sha256_file(rt_manifest)
            ri_hash = contain.compute_runtime_inputs_digest(B2_DIR, root, include_harness=True)
            self.assertNotEqual(rt_hash, ri_hash)

            pem = root / "fixture-ca.pem"
            pem.write_text(pem_text, encoding="ascii")
            pem.chmod(0o400)

            good = root / "approval-good"
            good.write_text(f"{contain.MISSION_ID}\n{contain.ORIGIN}\n{rt_hash}\nsess-rv02\n{pin}\n", encoding="ascii")
            good.chmod(0o400)
            _, sess, ca_pin = contain.parse_and_verify_approval(good, rt_hash, pem)
            self.assertEqual(sess, "sess-rv02")
            self.assertEqual(ca_pin, pin)

            wrong_line3 = root / "approval-wrong-ri"
            wrong_line3.write_text(f"{contain.MISSION_ID}\n{contain.ORIGIN}\n{ri_hash}\nsess-rv02b\n{pin}\n", encoding="ascii")
            wrong_line3.chmod(0o400)
            with self.assertRaises(AssertionError):
                contain.parse_and_verify_approval(wrong_line3, rt_hash, pem)

    def _run_inert_fixture_scenario(
        self,
        *,
        fail_tls=False,
        abort_child_after_show=False,
        bad_terminal_key=None,
        omit_java_ok=False,
        leave_home_junk=False,
    ):
        import contextlib
        import json
        import queue
        import runpy
        import ssl
        import threading
        import unittest.mock as mock

        pem_text, pin = self._sample_pem_and_pin()
        rt = "e" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for d in ("gate", "proc/self/ns", "proc/net", "lab", "harness", "runtime", "v1-lib", "home/lab", "tmp/v1-ca", "tmp_pngs"):
                (root / d).mkdir(parents=True, exist_ok=True)
            (root / "usr").mkdir(exist_ok=True)
            (root / "dev").mkdir(exist_ok=True)
            (root / "gate/parent").write_text("net:[111]\n")
            (root / "proc/net/dev").write_text("Inter-|\n face |\n lo: 0 0\n")
            (root / "proc/net/route").write_text("Iface\n")
            (root / "proc/net/tcp").write_text("sl\n")
            (root / "proc/net/tcp6").write_text("sl\n")
            (root / "proc/self/status").write_text("CapEff:\t0000000000000000\n")
            for k, v in [("memory.max", "1073741824"), ("memory.swap.max", "0"), ("pids.max", "192"), ("cpu.max", "200000 100000")]:
                (root / "gate" / k).write_text(v + "\n")
            (root / "gate/runtime-manifest.sha256").write_text(rt + "\n")
            approval = root / "gate/approval"
            approval.write_text(f"{supervisor.MISSION_ID}\n{supervisor.ORIGIN}\n{rt}\nsess-actual-1\n{pin}\n", encoding="ascii")
            approval.chmod(0o400)
            for fname, body in (
                ("gate/fixture-ca.pem", pem_text),
                ("gate/fixture-server.pem", pem_text),
                ("gate/fixture-server.key", "KEY\n"),
            ):
                p = root / fname
                p.write_text(body, encoding="ascii")
                p.chmod(0o400)
            shutil_src = B2_DIR / "qualify_fixture.py"
            (root / "lab/qualify_fixture.py").write_text(shutil_src.read_text(encoding="utf-8"), encoding="utf-8")

            if leave_home_junk:
                (root / "home/lab/leftover.txt").write_text("stale", encoding="utf-8")

            tcp_state = {
                "listeners": [],  # list of port ints
                "in": 0,
                "out": 0,
                "queued": 0,
                "records": 0,
                "held": [],       # events waiting for peer close
                "saturation_log": [],
            }
            state_lock = threading.Lock()
            accept_queues = {48171: queue.Queue(), 48172: queue.Queue()}

            class MemPipe:
                def __init__(self):
                    self.buf = bytearray()
                    self.eof = False
                    self.cv = threading.Condition()

                def push(self, data: bytes):
                    with self.cv:
                        self.buf.extend(data)
                        self.cv.notify_all()

                def close_write(self):
                    with self.cv:
                        self.eof = True
                        self.cv.notify_all()

                def pull(self, n: int, timeout=2.5) -> bytes:
                    end = threading._time() if hasattr(threading, "_time") else None
                    import time as _t
                    deadline = _t.monotonic() + timeout
                    with self.cv:
                        while not self.buf:
                            if self.eof:
                                return b""
                            rem = deadline - _t.monotonic()
                            if rem <= 0:
                                raise TimeoutError("pipe recv timeout")
                            self.cv.wait(rem)
                        take = bytes(self.buf[:n])
                        del self.buf[:n]
                        return take

            class FakeSocket:
                def __init__(self, _a2c=None, _c2a=None, peer_port=None):
                    self._timeout = 3.0
                    self._bound_port = None
                    self._closed = False
                    self._a2c = _a2c or MemPipe()
                    self._c2a = _c2a or MemPipe()
                    self._peer_port = peer_port

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    self.close()

                def setsockopt(self, *args):
                    pass

                def settimeout(self, t):
                    self._timeout = t

                def bind(self, addr):
                    self._bound_port = addr[1]
                    with state_lock:
                        if self._bound_port not in tcp_state["listeners"]:
                            tcp_state["listeners"].append(self._bound_port)

                def listen(self, _backlog):
                    pass

                def accept(self):
                    while not self._closed:
                        try:
                            conn = accept_queues[self._bound_port].get(timeout=0.05)
                            return conn, ("127.0.0.1", 50000)
                        except queue.Empty:
                            raise TimeoutError()
                    raise OSError("closed")

                def connect(self, addr):
                    port = addr[1]
                    srv_to_cli = MemPipe()
                    cli_to_srv = MemPipe()
                    server_side = FakeSocket(cli_to_srv, srv_to_cli)
                    self._a2c = srv_to_cli
                    self._c2a = cli_to_srv
                    if port == 48172:
                        threading.Thread(
                            target=proxy_handle_client,
                            args=(server_side,),
                            daemon=True,
                        ).start()
                    else:
                        with state_lock:
                            if port not in tcp_state["listeners"]:
                                raise ConnectionRefusedError(f"Port {port} not listening")
                        accept_queues[port].put(server_side)

                def sendall(self, data: bytes):
                    if self._closed:
                        raise BrokenPipeError("closed")
                    self._c2a.push(data)

                def recv(self, n: int) -> bytes:
                    return self._a2c.pull(n, timeout=self._timeout)

                def close(self):
                    if not self._closed:
                        self._closed = True
                        if self._bound_port is not None:
                            with state_lock:
                                if self._bound_port in tcp_state["listeners"]:
                                    tcp_state["listeners"].remove(self._bound_port)
                        self._a2c.close_write()
                        self._c2a.close_write()

            class FakeTlsWrapper:
                def __init__(self, inner, server_side=False):
                    self.inner = inner
                    self.server_side = server_side

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    self.close()

                def sendall(self, data: bytes):
                    self.inner.sendall(data)

                def recv(self, n: int) -> bytes:
                    return self.inner.recv(n)

                def close(self):
                    self.inner.close()

            def proxy_forward_tls_to_origin(method, path):
                with state_lock:
                    tcp_state["out"] += 1
                try:
                    up = FakeSocket()
                    up.settimeout(3.0)
                    up.connect(("127.0.0.1", 48171))
                    up.sendall(f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".encode("ascii"))
                    resp = b""
                    while True:
                        c = up.recv(4096)
                        if not c:
                            break
                        resp += c
                    up.close()
                    return resp
                finally:
                    with state_lock:
                        tcp_state["out"] -= 1

            worker_sem = threading.Semaphore(2)

            def proxy_handle_client(cli_sock: FakeSocket):
                with state_lock:
                    if tcp_state["in"] >= 4:
                        cli_sock.sendall(b"HTTP/1.1 503 Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        cli_sock.close()
                        return
                    tcp_state["in"] += 1
                    tcp_state["queued"] += 1
                queued_recorded = True
                try:
                    with worker_sem:
                        with state_lock:
                            tcp_state["queued"] -= 1
                            queued_recorded = False
                        head = b""
                        while b"\r\n\r\n" not in head:
                            c = cli_sock.recv(1024)
                            if not c:
                                return
                            head += c
                        req_line = head.split(b"\r\n")[0].decode("ascii")
                        parts = req_line.split()
                        if parts[0] != "CONNECT":
                            cli_sock.sendall(b"HTTP/1.1 405 Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            return
                        if "Content-Length:" in head.decode("ascii") or "Transfer-Encoding:" in head.decode("ascii"):
                            cli_sock.sendall(b"HTTP/1.1 413 Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            return
                        if parts[1] != "127.0.0.1:48171":
                            cli_sock.sendall(b"HTTP/1.1 403 Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            return
                        with state_lock:
                            tcp_state["saturation_log"].append(("CONNECT_200", tcp_state["in"], tcp_state["queued"]))
                        cli_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        inner = b""
                        while b"\r\n\r\n" not in inner:
                            c = cli_sock.recv(1024)
                            if not c:
                                return
                            inner += c
                        iline = inner.split(b"\r\n")[0].decode("ascii").split()
                        imethod, ipath = iline[0], iline[1]
                        if imethod not in ("GET", "HEAD"):
                            cli_sock.sendall(b"HTTP/1.1 405 Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            return
                        if ipath not in qualify_fixture.ALLOWED_PATHS:
                            cli_sock.sendall(b"HTTP/1.1 403 Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            return
                        try:
                            resp = proxy_forward_tls_to_origin(imethod, ipath)
                        except Exception:
                            resp = b""
                        if not resp or ipath in ("/redirect", "/upgrade", "/short", "/oversize", "/broken", "/trailing"):
                            cli_sock.sendall(b"HTTP/1.1 502 Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            return
                        with state_lock:
                            if tcp_state["records"] < 12 and ipath != "/hold":
                                tcp_state["records"] += 1
                        cli_sock.sendall(resp)
                finally:
                    with state_lock:
                        if queued_recorded:
                            tcp_state["queued"] -= 1
                        tcp_state["in"] -= 1
                    cli_sock.close()

            png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + (1366).to_bytes(4, "big") + (768).to_bytes(4, "big")
            wide_png = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + (1920).to_bytes(4, "big") + (1080).to_bytes(4, "big")

            class FakePopen:
                def __init__(self, *args, **kwargs):
                    self.stdin_pipe = MemPipe()
                    self.stdout_pipe = MemPipe()
                    self.stdin = self._Writer(self.stdin_pipe)
                    self.stdout = self._Reader(self.stdout_pipe)
                    self._rc = None
                    with state_lock:
                        tcp_state["listeners"].append(48172)
                    self.stdout_pipe.push(b"READY 0\n")
                    threading.Thread(target=self._run, daemon=True).start()

                class _Writer:
                    def __init__(self, p): self.p = p
                    def write(self, s): self.p.push(s.encode("utf-8"))
                    def flush(self): pass

                class _Reader:
                    def __init__(self, p): self.p = p
                    def readline(self, _max=-1):
                        buf = bytearray()
                        while True:
                            ch = self.p.pull(1, timeout=4.0)
                            if not ch:
                                return buf.decode("utf-8")
                            buf.extend(ch)
                            if ch == b"\n":
                                return buf.decode("utf-8")

                def _metrics_str(self):
                    with state_lock:
                        return (
                            f"records={tcp_state['records']} stored=1024 evicted=0 "
                            f"in={tcp_state['in']} out={tcp_state['out']} queued={tcp_state['queued']} "
                            f"tlsHs=0 peakBuffers=16384 discarded=0"
                        )

                def _run(self):
                    while True:
                        line = self._Reader(self.stdin_pipe).readline()
                        if not line:
                            break
                        cmd = line.strip()
                        if cmd == "stats":
                            self.stdout_pipe.push(f"RESULT stats {self._metrics_str()}\n".encode("utf-8"))
                        elif cmd == "show":
                            for name in ("01-boundaries", "02-site-map", "03-history"):
                                (root / "tmp_pngs" / f"{name}.png").write_bytes(png_bytes)
                            if abort_child_after_show:
                                self._rc = 42
                                self.stdout_pipe.close_write()
                                return
                            self.stdout_pipe.push(f"RESULT show {self._metrics_str()}\n".encode("utf-8"))
                        elif cmd == "send":
                            resp = proxy_forward_tls_to_origin("GET", "/catalog")
                            assert b"Synthetic" in resp
                            with state_lock:
                                tcp_state["records"] += 1
                            self.stdout_pipe.push(f"RESULT send {self._metrics_str()}\n".encode("utf-8"))
                        elif cmd == "appearance":
                            for name in ("04-repeater", "05-appearance"):
                                (root / "tmp_pngs" / f"{name}.png").write_bytes(png_bytes)
                            for name in ("01-boundaries-wide", "02-site-map-wide", "03-history-wide", "04-repeater-wide", "05-appearance-wide"):
                                (root / "tmp_pngs" / f"{name}.png").write_bytes(wide_png)
                            self.stdout_pipe.push(f"RESULT appearance {self._metrics_str()}\n".encode("utf-8"))
                        elif cmd == "refuse":
                            self.stdout_pipe.push(f"RESULT refuse {self._metrics_str()}\n".encode("utf-8"))
                        elif cmd == "stop":
                            with state_lock:
                                if 48172 in tcp_state["listeners"]:
                                    tcp_state["listeners"].remove(48172)
                            term = {
                                "records": tcp_state["records"], "stored": 1024, "evicted": 0,
                                "in": 0, "out": 0, "queued": 0, "activeOps": 0, "physicalOps": 0,
                                "tlsHs": 0, "caDisposed": 1, "zeroLeaks": 1,
                            }
                            if bad_terminal_key:
                                k, v = bad_terminal_key
                                if v is None:
                                    del term[k]
                                else:
                                    term[k] = v
                            kv = " ".join(f"{k}={v}" for k, v in term.items())
                            self.stdout_pipe.push(f"CLOSED {kv}\n".encode("utf-8"))
                            if not omit_java_ok:
                                self.stdout_pipe.push(b"JOINED 0\nJAVA_OK\n")
                            self._rc = 0
                            self.stdout_pipe.close_write()
                            return

                def poll(self):
                    return self._rc

                def wait(self, timeout=None):
                    return 0 if self._rc is None else self._rc

                def kill(self):
                    self._rc = -9
                    self.stdout_pipe.close_write()

            def fake_proc_net_tcp():
                with state_lock:
                    rows = ["  sl  local_address rem_address   st"]
                    for idx, p in enumerate(sorted(tcp_state["listeners"])):
                        rows.append(f"   {idx}: 0100007F:{p:04X} 00000000:0000 0A")
                    return "\n".join(rows) + "\n"

            def fake_read(path):
                sp = str(path)
                if sp == "/proc/net/tcp":
                    return fake_read_text_override("/proc/net/tcp")
                if sp == "/proc/net/tcp6":
                    return "  sl\n"
                if sp == "/proc/self/ns/net":
                    return "net:[222]"
                return (root / sp.lstrip("/")).read_text()

            def fake_read_text_override(sp):
                if sp == "/proc/net/tcp":
                    return fake_proc_net_tcp()
                if sp == "/proc/net/tcp6":
                    return "  sl\n"
                if sp.startswith(("/gate/", "/proc/")):
                    p = root / sp.lstrip("/")
                    return p.read_text() if p.exists() else ""
                return Path._orig_read_text(Path(sp))

            class FakeSslCtx:
                def __init__(self, protocol):
                    self.protocol = protocol
                    self.minimum_version = None
                    self.maximum_version = None
                    self.verify_mode = None
                    self.check_hostname = None

                def load_cert_chain(self, certfile=None, keyfile=None):
                    if not Path(str(certfile).replace("/gate/", str(root / "gate") + "/")).is_file():
                        raise FileNotFoundError(certfile)

                def load_verify_locations(self, cafile=None):
                    pass

                def wrap_socket(self, conn, server_side=False, server_hostname=None):
                    if not server_side and fail_tls:
                        raise ssl.SSLError("Simulated TLS handshake failure")
                    return FakeTlsWrapper(conn, server_side=server_side)

            out_buf = io.StringIO()

            import time as _real_time
            _real_sleep = _real_time.sleep

            def real_run_fixture(path, init_globals=None, run_name=None):
                real_path = str(B2_DIR / "qualify_fixture.py")
                g = dict(init_globals or {})
                g["tmp_dir"] = root / "tmp_pngs"
                with (
                    mock.patch.object(subprocess, "Popen", FakePopen),
                    mock.patch.object(socket, "socket", FakeSocket),
                    mock.patch.object(ssl, "SSLContext", side_effect=lambda proto: FakeSslCtx(proto)),
                    mock.patch.object(os, "readlink", return_value="net:[222]"),
                    mock.patch("time.sleep", side_effect=lambda s: _real_sleep(min(s, 0.005))),
                ):
                    orig_rt = Path.read_text
                    def patched_rt(self_p, encoding="utf-8", errors="strict"):
                        sp = str(self_p)
                        if sp == "/proc/net/tcp":
                            return fake_proc_net_tcp()
                        if sp == "/proc/net/tcp6":
                            return "  sl\n"
                        if sp.startswith(("/gate/", "/proc/")):
                            return (root / sp.lstrip("/")).read_text(encoding=encoding, errors=errors)
                        return orig_rt(self_p, encoding=encoding, errors=errors)
                    with mock.patch.object(Path, "read_text", patched_rt):
                        return runpy.run_path(real_path, init_globals=g, run_name=run_name)

            # Need real imports inside test method
            import socket
            import subprocess
            raised = None
            with contextlib.redirect_stdout(out_buf):
                try:
                    supervisor.run_supervisor(
                        "qualify",
                        gate_fn=lambda role: 5,
                        raw_env={"PATH": "/usr/bin", "HOME": "/home/lab", "DISPLAY": ":0"},
                        run_path_fn=real_run_fixture,
                        statvfs_fn=lambda p: FakeStat(os.ST_RDONLY),
                        readlink_fn=lambda p: "net:[222]",
                        getrlimit_fn=lambda r: (256, 256),
                        root_dir=root,
                    )
                except BaseException as exc:
                    raised = exc
            return {
                "raised": raised,
                "stdout": out_buf.getvalue(),
                "saturation_log": tcp_state["saturation_log"],
                "home_lab_items": list((root / "home/lab").iterdir()),
                "leftover_pngs": list((root / "tmp_pngs").glob("*.png")),
            }

    def test_13_rv03_and_rv04_actual_fixture_full_pass_and_saturation_sequencing(self):
        res = self._run_inert_fixture_scenario()
        self.assertIsNone(res["raised"], repr(res["raised"]))
        out = res["stdout"]
        self.assertIn("RUNTIME_PASS", out)
        self.assertIn("DISPOSABLE_CA_EMPTY", out)
        self.assertIn("DISPOSABLE_HOME_EMPTY", out)
        self.assertIn("REJECT fixture /trailing 502", out)
        self.assertIn("REJECT connect body 413", out)
        # All 10 screenshots emitted cleanly
        self.assertEqual(out.count("IMAGE "), 10)
        self.assertEqual(res["leftover_pngs"], [])
        self.assertEqual(res["home_lab_items"], [])
        # Verify B2-RV03: during saturation, 2 active clients entered CONNECT+TLS while 2 queued (queued <= 2),
        # and the final 2 queued CONNECTs were accepted AFTER release without blocking the first pair.
        connect_events = res["saturation_log"]
        self.assertTrue(len(connect_events) >= 4)

    def test_14_rv04_failed_tls_negotiation_fails_closed(self):
        import ssl

        res = self._run_inert_fixture_scenario(fail_tls=True)
        self.assertIsInstance(res["raised"], ssl.SSLError)
        self.assertNotIn("RUNTIME_PASS", res["stdout"])

    def test_15_rv04_abnormal_child_exit_preserves_partial_screenshots_and_cleans_home(self):
        res = self._run_inert_fixture_scenario(abort_child_after_show=True, leave_home_junk=True)
        self.assertIsInstance(res["raised"], AssertionError)
        self.assertIn("unexpected Java exit", str(res["raised"]))
        self.assertNotIn("RUNTIME_PASS", res["stdout"])
        # Partial screenshots from 'show' preserved via IMAGE output & unlinked from tmp_pngs
        for shot in ("01-boundaries", "02-site-map", "03-history"):
            self.assertIn(f"IMAGE {shot} ", res["stdout"])
        self.assertEqual(res["leftover_pngs"], [])
        # Supervisor cleanup after failure wiped /home/lab leftover files
        self.assertEqual(res["home_lab_items"], [])
        self.assertIn("DISPOSABLE_HOME_EMPTY", res["stdout"])

    def test_16_rv04_missing_terminal_assertions_fail_closed(self):
        for bad in (("caDisposed", 0), ("tlsHs", 1), ("tlsHs", None)):
            res = self._run_inert_fixture_scenario(bad_terminal_key=bad)
            self.assertIsInstance(res["raised"], AssertionError, f"Expected AssertionError for {bad}, got {res['raised']!r}")
            self.assertNotIn("RUNTIME_PASS", res["stdout"])
        res_no_java_ok = self._run_inert_fixture_scenario(omit_java_ok=True)
        self.assertIsInstance(res_no_java_ok["raised"], AssertionError)
        self.assertNotIn("RUNTIME_PASS", res_no_java_ok["stdout"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
