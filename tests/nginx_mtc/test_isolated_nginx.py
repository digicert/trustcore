"""Hermetic harness teardown/readiness/diagnostic regressions."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

SAMPLES = Path(__file__).resolve().parents[2] / "samples/nginx_mtc"
sys.path.insert(0, str(SAMPLES))
import isolated_nginx as harness


class HarnessTests(unittest.TestCase):
    def test_running_nginx_must_load_both_connector_libraries(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            libraries = [directory / "libopenssl_shim.so", directory / "libcrypto.so.3",
                         directory / "libnanossl.so", directory / "libnanocrypto.so"]
            for library in libraries:
                library.touch()
            def mapping(library):
                return f"1000-2000 r-xp 00000000 00:2a {library.stat().st_ino} /work/{library.name}\n"
            runner = harness.NginxRunner(container="test", library_dir=name)
            with patch.object(harness, "command", return_value="".join(map(mapping, libraries)).encode()):
                runner.verify_libraries(123, directory)
            negative_crypto_map = "".join(map(mapping, (libraries[0], libraries[2], libraries[3])))
            with patch.object(harness, "command", return_value=negative_crypto_map.encode()):
                with self.assertRaisesRegex(RuntimeError, "did not load connector library libcrypto.so.3"):
                    runner.verify_libraries(123, directory)

            libraries[0].unlink()
            with patch.object(harness, "command", return_value=b""):
                with self.assertRaisesRegex(RuntimeError, "cannot verify connector library libopenssl_shim.so"):
                    runner.verify_libraries(123, directory)

    def test_mapping_requires_absolute_paired_roots_and_container(self):
        for kwargs in [
            {"container": "test", "host_root": "/host"},
            {"container": "test", "container_root": "/work"},
            {"host_root": "/host", "container_root": "/work"},
            {"container": "test", "host_root": "relative", "container_root": "/work"},
            {"container": "test", "host_root": "/host", "container_root": "relative"},
        ]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                harness.NginxRunner(**kwargs)

    def test_no_mapping_defaults_to_identical_host_and_container_roots(self):
        with tempfile.TemporaryDirectory() as name:
            runner = harness.NginxRunner(container="test")
            self.assertIsNone(runner.host_root)
            self.assertIsNone(runner.container_root)
            self.assertEqual(runner.container_path(Path(name) / "lib"), str(Path(name) / "lib"))

    def test_mapping_preserves_paths_outside_root(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name) / "repo"
            runner = harness.NginxRunner(container="test", host_root=root, container_root="/work")
            self.assertEqual(runner.container_path(root / "lib"), "/work/lib")
            self.assertEqual(runner.container_path(Path(name) / "repo-other" / "file"),
                             str(Path(name) / "repo-other" / "file"))

    def test_container_mount_translates_nginx_paths_and_pid_ownership(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            directory = root / "runtime"
            runner = harness.NginxRunner(container="test", library_dir=str(root / "lib"),
                                         provider_config=root / "openssl.cnf",
                                         host_root=root, container_root=Path("/work"))
            with patch.object(harness, "command") as command, \
                 patch.object(harness.subprocess, "Popen"), \
                 patch.object(harness, "wait_ready", return_value=123), \
                 patch.object(runner, "verify_libraries"), \
                 patch.object(harness, "stop_process"), \
                 patch.object(harness, "listener_absent", return_value=True):
                with harness.isolated_nginx(directory, runner, "fixture.example",
                                            [(root / "cert.pem", root / "key.pem")]):
                    config = (directory / "nginx.conf").read_text()
                    self.assertIn("pid /work/runtime/nginx.pid;", config)
                    self.assertIn('ssl_certificate "/work/cert.pem";', config)
                    self.assertIn('ssl_certificate_key "/work/key.pem";', config)
                    argv = command.call_args.args[0]
                    self.assertIn("LD_LIBRARY_PATH=/work/lib", argv)
                    self.assertIn("OPENSSL_CONF=/work/openssl.cnf", argv)
                    self.assertIn("/work/runtime/nginx.conf", argv)
                    command.return_value = b"nginx\0-c\0/work/runtime/nginx.conf\0"
                    self.assertEqual(runner.owned_pid(directory, directory / "nginx.conf", pid=123), 123)

    def test_provider_config_is_copied_from_sample(self):
        with tempfile.TemporaryDirectory() as name:
            config = harness.write_provider_config(Path(name))
            self.assertEqual(config, Path(name) / "openssl.cnf")
            self.assertEqual(config.read_bytes(), (SAMPLES / "openssl.cnf").read_bytes())

    def test_fixed_port_is_used_in_config(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            runner = harness.NginxRunner(library_dir="/lib", provider_config=directory / "openssl.cnf")
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                requested_port = sock.getsockname()[1]
            with patch.object(harness, "command"), \
                 patch.object(harness.subprocess, "Popen"), \
                 patch.object(harness, "wait_ready", return_value=123), \
                 patch.object(runner, "verify_libraries"), \
                 patch.object(harness, "stop_process"), \
                 patch.object(harness, "listener_absent", return_value=True):
                with harness.isolated_nginx(directory, runner, "fixture.example", [], port=requested_port) as port:
                    self.assertEqual(port, requested_port)
                    self.assertIn(f"listen 127.0.0.1:{requested_port} ssl;", (directory / "nginx.conf").read_text())

    def test_occupied_fixed_port_fails_without_starting_nginx(self):
        with tempfile.TemporaryDirectory() as name, socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            with patch.object(harness, "command") as command:
                with self.assertRaisesRegex(RuntimeError, f"Cannot bind 127.0.0.1:{port}"):
                    with harness.isolated_nginx(Path(name), harness.NginxRunner(),
                                                "fixture.example", [], port=port):
                        self.fail("unexpectedly started nginx")
                command.assert_not_called()
                self.assertEqual(listener.getsockname()[1], port)

    def test_failed_readiness_does_not_claim_unowned_listener(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            runner = harness.NginxRunner(library_dir="/lib", provider_config=directory / "openssl.cnf")
            with patch.object(harness, "command"), \
                 patch.object(harness.subprocess, "Popen"), \
                 patch.object(harness, "wait_ready", side_effect=RuntimeError("startup failed")), \
                 patch.object(harness, "stop_process") as stop, \
                 patch.object(harness, "listener_absent") as absent:
                with self.assertRaisesRegex(RuntimeError, "startup failed"):
                    with harness.isolated_nginx(directory, runner, "fixture.example", []):
                        self.fail("unexpectedly started nginx")
                stop.assert_called_once()
                absent.assert_not_called()

    def test_library_verification_failure_stops_server(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            runner = harness.NginxRunner(library_dir="/lib", provider_config=directory / "openssl.cnf")
            with patch.object(harness, "command"), \
                 patch.object(harness.subprocess, "Popen"), \
                 patch.object(harness, "wait_ready", return_value=123), \
                 patch.object(runner, "verify_libraries", side_effect=RuntimeError("wrong library")), \
                 patch.object(harness, "stop_process") as stop, \
                 patch.object(harness, "listener_absent", return_value=True):
                with self.assertRaisesRegex(RuntimeError, "wrong library"):
                    with harness.isolated_nginx(directory, runner, "fixture.example", []):
                        self.fail("unexpectedly accepted nginx")
                stop.assert_called_once()
                self.assertEqual(stop.call_args.kwargs["pid"], 123)

    def test_transient_pidfile_is_not_ready(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            for content in ["", "12", "partial", "12x\n", "0\n", "1\n", "9" * 40 + "\n"]:
                with self.subTest(content=repr(content)):
                    (directory / "nginx.pid").write_text(content)
                    self.assertIsNone(harness.NginxRunner().owned_pid(directory, directory / "nginx.conf"))

    def test_empty_pidfile_readiness_retries_until_complete(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            config = directory / "nginx.conf"
            pidfile = directory / "nginx.pid"
            pidfile.write_text("")
            process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", str(config)])
            try:
                def complete_pidfile(_):
                    pidfile.write_text(str(process.pid) + "\n")
                with patch.object(harness.socket, "create_connection", return_value=MagicMock()), \
                     patch.object(harness.time, "sleep", side_effect=complete_pidfile) as retry:
                    pid = harness.wait_ready(process, harness.NginxRunner(), directory, config, 18443, attempts=2)
                self.assertEqual(pid, process.pid)
                retry.assert_called_once()
            finally:
                process.terminate()
                process.wait(timeout=3)

    def test_empty_pidfile_teardown_reaps_direct_child(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            (directory / "nginx.pid").write_text("")
            process = subprocess.Popen(["sleep", "30"])
            try:
                harness.stop_process(process, harness.NginxRunner(), directory, directory / "nginx.conf", timeout=.1)
                self.assertIsNotNone(process.poll())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=3)

    def test_initial_lookup_error_still_reaps_owned_child(self):
        for error in [ValueError("invalid PID"), RuntimeError("lookup failed"), OSError("read failed")]:
            with self.subTest(error=type(error).__name__):
                process, runner = MagicMock(), MagicMock()
                process.poll.return_value = None
                runner.owned_pid.side_effect = error
                with self.assertRaises(type(error)):
                    harness.stop_process(process, runner, Path("/p"), Path("/p/nginx.conf"), timeout=.1)
                process.terminate.assert_called_once()
                process.wait.assert_called_once()
                runner.signal.assert_not_called()

    def test_cached_ready_pid_survives_pidfile_truncation_during_teardown(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            config = directory / "nginx.conf"
            pidfile = directory / "nginx.pid"
            process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", str(config)])
            try:
                pidfile.write_text("")
                harness.stop_process(process, harness.NginxRunner(), directory, config, pid=process.pid, timeout=.1)
                self.assertIsNotNone(process.poll())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=3)

    def test_direct_child_ignoring_term_is_killed_and_reaped(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            config = directory / "nginx.conf"
            process = subprocess.Popen([sys.executable, "-u", "-c",
                "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready'); time.sleep(60)",
                str(config)], stdout=subprocess.PIPE)
            try:
                self.assertEqual(process.stdout.readline(), b"ready\n")
                (directory / "nginx.pid").write_text(str(process.pid) + "\n")
                harness.stop_process(process, harness.NginxRunner(), directory, config, timeout=.1)
                self.assertEqual(process.returncode, -signal.SIGKILL)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdout.close()

    def test_container_timeout_kills_owned_child_and_wrapper(self):
        process = MagicMock()
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired("exec", 1), 0]
        runner = MagicMock()
        runner.owned_pid.return_value = 123
        harness.stop_process(process, runner, Path("/private"), Path("/private/nginx.conf"), timeout=.1)
        self.assertEqual([c.args[1] for c in runner.signal.call_args_list], [signal.SIGTERM, signal.SIGKILL])
        process.kill.assert_called_once()

    def test_timeout_lookup_failure_still_reaps_exec_wrapper(self):
        for error in [FileNotFoundError("server exited"), RuntimeError("podman cat failed")]:
            with self.subTest(error=type(error).__name__):
                process, runner = MagicMock(), MagicMock()
                process.poll.return_value = None
                process.wait.side_effect = [subprocess.TimeoutExpired("exec", 1), 0]
                runner.owned_pid.side_effect = [123, error]
                with self.assertRaises(type(error)):
                    harness.stop_process(process, runner, Path("/p"), Path("/p/nginx.conf"), timeout=.1)
                process.kill.assert_called_once()
                self.assertEqual(process.wait.call_count, 2)

    def test_connection_reset_counts_as_absent_listener(self):
        with patch.object(harness.socket, "create_connection", side_effect=ConnectionResetError):
            self.assertTrue(harness.listener_absent(18443))

    def test_readiness_cannot_accept_a_different_listener_without_pid(self):
        process, runner = MagicMock(), MagicMock()
        process.poll.return_value = None
        runner.owned_pid.return_value = None
        with patch.object(harness.socket, "create_connection", return_value=MagicMock()), \
             patch.object(harness.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "did not become ready"):
                harness.wait_ready(process, runner, Path("/p"), Path("/p/nginx.conf"), 18443, attempts=1)

    def test_readiness_checks_process_after_connect(self):
        process, runner = MagicMock(), MagicMock()
        process.poll.side_effect = [None, 1]
        runner.owned_pid.return_value = 123
        with patch.object(harness.socket, "create_connection", return_value=MagicMock()), \
             patch.object(harness.time, "sleep"):
            with self.assertRaises(RuntimeError):
                harness.wait_ready(process, runner, Path("/p"), Path("/p/nginx.conf"), 18443, attempts=1)
        self.assertEqual(process.poll.call_count, 2)

    def test_pidfile_cannot_authorize_unrelated_process(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            (directory / "nginx.pid").write_text(str(os.getpid()) + "\n")
            with self.assertRaisesRegex(RuntimeError, "unrelated"):
                harness.NginxRunner().owned_pid(directory, directory / "nginx.conf")


if __name__ == "__main__":
    unittest.main()
