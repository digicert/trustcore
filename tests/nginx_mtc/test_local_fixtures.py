"""Tests for local NGINX fixture handling and acceptance evidence."""
import importlib.util
import io
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[0] / "local_integration.py"
spec = importlib.util.spec_from_file_location("local_integration", SOURCE)
local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local)


@unittest.skipUnless(shutil.which("openssl"), "openssl is required for the local fixture")
class FallbackFixtureTests(unittest.TestCase):
    def test_selected_client_generates_backdated_fallback_without_path_lookup(self):
        client = shutil.which("openssl")
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            key = root / "fixture.key"
            subprocess.run([client, "genpkey", "-algorithm", "EC", "-pkeyopt",
                            "ec_paramgen_curve:P-256", "-out", str(key)], check=True, capture_output=True)
            output = root / "traditional.pem"
            before = datetime.now(timezone.utc)
            with patch.dict("os.environ", {"PATH": ""}):
                local.write_fallback_certificate(client, key, "fixture.example", output, root)
            after = datetime.now(timezone.utc)
            text = subprocess.run([client, "x509", "-in", str(output), "-noout", "-dates",
                                   "-ext", "subjectAltName"],
                                  capture_output=True, text=True, check=True).stdout
            dates = dict(line.split("=", 1) for line in text.splitlines() if line.startswith("not"))
            start = datetime.strptime(dates["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            end = datetime.strptime(dates["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            self.assertLessEqual(before - local.FALLBACK_BACKDATE - timedelta(seconds=1), start)
            self.assertLessEqual(start, after - local.FALLBACK_BACKDATE)
            self.assertLessEqual(before + timedelta(days=1) - timedelta(seconds=1), end)
            self.assertLessEqual(end, after + timedelta(days=1))
            self.assertIn("DNS:fixture.example", text)
            subprocess.run([client, "verify", "-CAfile", str(output), str(output)],
                           capture_output=True, check=True)

    def test_fallback_generation_reports_client_failure(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            with self.assertRaisesRegex(RuntimeError, "failed.*diagnostics.log"):
                local.write_fallback_certificate(shutil.which("openssl"), root / "missing.key",
                                                 "fixture.example", root / "traditional.pem", root)
            self.assertTrue((root / "diagnostics.log").is_file())


class LandmarkEnvironmentNameTests(unittest.TestCase):
    def test_serial_output_becomes_canonical_environment_name(self):
        with patch.object(local, "command", return_value=b"serial=0100000000000a\n"):
            self.assertEqual(
                local.landmark_serial_environment_name("client", "/landmark.pem"),
                "MTC_LANDMARK_0100000000000A")

    def test_invalid_or_unbounded_serial_output_is_rejected(self):
        for output in [b"serial=0x10\n", b"serial=01\n", b"serial=1\n",
                   b"serial=FFFFFFFFFFFFFFFFF\n"]:
            with self.subTest(output=output), \
                 patch.object(local, "command", return_value=output):
                with self.assertRaisesRegex(ValueError, "serial"):
                    local.landmark_serial_environment_name("client", "/landmark.pem")


class LandmarkIntegrationOrchestrationTests(unittest.TestCase):
    def test_landmark_cases_cover_current_stale_missing_and_invalid_values(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            acceptance = local.LocalAcceptance.__new__(local.LocalAcceptance)
            acceptance.runtime = root
            acceptance.args = type("Args", (), {})()
            acceptance.fixture = root / "standalone.pem"
            acceptance.landmark_cert = root / "landmark.pem"
            acceptance.landmark_variable_name = "MTC_LANDMARK_0100000000000A"
            acceptance.strict = ["-mtc_cas", "/mtc-ca.pem"]
            launches = []

            def observe_launch(name, certificate, cases, **kwargs):
                launches.append((name, os.environ.get(acceptance.landmark_variable_name),
                                 cases[0].certificate, kwargs["additional_certificates"]))

            inherited = {
                "MTC_CA_ID": "32473.1",
                "MTC_LOG": "1",
                "MTC_LANDMARKS": str(root / "landmarks.txt"),
                "MTC_SUBTREES": str(root / "subtrees.txt"),
                "MTC_LANDMARK_0100000000000A": "9",
            }
            with patch.dict("os.environ", inherited, clear=True), \
                 patch.object(acceptance, "serve_cases", side_effect=observe_launch):
                acceptance.landmark_cases()
                self.assertEqual(os.environ["MTC_LANDMARK_0100000000000A"], "9")

            self.assertEqual([entry[0] for entry in launches], [
                "landmark-current", "landmark-stale-fallback",
                "landmark-missing-fallback", "landmark-invalid-fallback",
            ])
            self.assertEqual([entry[1] for entry in launches], ["1", "1", None, "not-a-number"])
            self.assertEqual(launches[0][2], acceptance.landmark_cert)
            self.assertEqual([entry[2] for entry in launches[1:]], [acceptance.fixture] * 3)
            self.assertTrue(all(entry[3] == [acceptance.landmark_cert] for entry in launches))


class ManualServerTests(unittest.TestCase):
    def arguments(self, root):
        return ["local_integration.py", "--container", "local-test",
                "--library-dir", str(root / "lib"), "--fixture-cert", str(root / "mtc.pem"),
                "--fixture-key", str(root / "test.key"), "--hostname", "fixture.example",
                "--runtime-dir", str(root / "runtime")]

    def test_manual_serves_only_supplied_certificate_and_cleans_up_on_interrupt(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            with patch.object(local.sys, "argv", self.arguments(root) + ["--manual"]), \
                 patch.object(local, "fingerprint", return_value="expected-digest"), \
                 patch.object(local, "isolated_nginx") as server, \
                 patch.object(local.signal, "pause", side_effect=KeyboardInterrupt), \
                 patch.object(local.LocalAcceptance, "execute") as acceptance, \
                 patch.object(local.sys, "stdout", new_callable=io.StringIO) as output:
                server.return_value.__enter__.return_value = 12345
                self.assertEqual(local.main(), 0)
                pairs = server.call_args.args[3]
                self.assertEqual(pairs, [(root / "mtc.pem", root / "test.key")])
                self.assertIsNone(server.call_args.kwargs["port"])
                server.return_value.__exit__.assert_called_once_with(None, None, None)
                acceptance.assert_not_called()
                self.assertIn("READY: 127.0.0.1:12345", output.getvalue())
                self.assertIn("no verification or acceptance tests have run", output.getvalue())

    def test_manual_passes_fixed_port_to_server(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            with patch.object(local.sys, "argv", self.arguments(root) + ["--manual", "--port", "14443"]), \
                 patch.object(local, "fingerprint", return_value="expected-digest"), \
                 patch.object(local, "isolated_nginx") as server, \
                 patch.object(local.signal, "pause", side_effect=KeyboardInterrupt), \
                 patch.object(local.sys, "stdout", new_callable=io.StringIO):
                server.return_value.__enter__.return_value = 14443
                self.assertEqual(local.main(), 0)
                self.assertEqual(server.call_args.kwargs["port"], 14443)

    def test_manual_loads_additional_certificates_with_same_key_in_order(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            options = ["--manual", "--additional-cert", str(root / "standalone.pem"),
                       "--additional-cert", str(root / "landmark.pem")]
            with patch.object(local.sys, "argv", self.arguments(root) + options), \
                 patch.object(local, "fingerprint", side_effect=["first", "second", "third"]), \
                 patch.object(local, "isolated_nginx") as server, \
                 patch.object(local.signal, "pause", side_effect=KeyboardInterrupt), \
                 patch.object(local.sys, "stdout", new_callable=io.StringIO) as output:
                server.return_value.__enter__.return_value = 12345
                self.assertEqual(local.main(), 0)
                self.assertEqual(server.call_args.args[3], [
                    (root / "mtc.pem", root / "test.key"),
                    (root / "standalone.pem", root / "test.key"),
                    (root / "landmark.pem", root / "test.key"),
                ])
                for digest, name in [("first", "mtc.pem"), ("second", "standalone.pem"),
                                     ("third", "landmark.pem")]:
                    self.assertIn(f"{digest} ({root / name})", output.getvalue())

    def test_additional_cert_rejected_in_automated_mode(self):
        with tempfile.TemporaryDirectory() as name:
            with patch.object(local.sys, "argv", self.arguments(Path(name)) +
                              ["--additional-cert", "/extra.pem"]), \
                 patch.object(local.sys, "stderr", new_callable=io.StringIO) as error:
                with self.assertRaises(SystemExit) as raised:
                    local.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--additional-cert requires --manual", error.getvalue())

    def test_port_rejects_invalid_values_and_automated_mode(self):
        with tempfile.TemporaryDirectory() as name:
            base = self.arguments(Path(name))
            for options, message in [
                (["--manual", "--port", "0"], "--port must be between 1 and 65535"),
                (["--manual", "--port", "65536"], "--port must be between 1 and 65535"),
                (["--port", "14443"], "--port requires --manual"),
            ]:
                with self.subTest(options=options), \
                     patch.object(local.sys, "argv", base + options), \
                     patch.object(local.sys, "stderr", new_callable=io.StringIO) as error:
                    with self.assertRaises(SystemExit) as raised:
                        local.main()
                    self.assertEqual(raised.exception.code, 2)
                    self.assertIn(message, error.getvalue())

    def test_automated_mode_requires_client_ca_and_output(self):
        with tempfile.TemporaryDirectory() as name:
            base = self.arguments(Path(name))
            for options, missing in [([], "--client"),
                                     (["--client", "/client"], "--ca"),
                                     (["--client", "/client", "--ca", "/ca.pem"], "--output")]:
                with self.subTest(missing=missing), \
                     patch.object(local.sys, "argv", base + options), \
                     patch.object(local.sys, "stderr", new_callable=io.StringIO) as error:
                    with self.assertRaises(SystemExit) as raised:
                        local.main()
                    self.assertEqual(raised.exception.code, 2)
                    self.assertIn(missing + " is required", error.getvalue())

    def test_manual_rejects_automated_options(self):
        with tempfile.TemporaryDirectory() as name:
            for options in [["--client", "/client"], ["--ca", "/ca.pem"],
                            ["--output", "/results.json"], ["--early-data"]]:
                with self.subTest(options=options), \
                     patch.object(local.sys, "argv", self.arguments(Path(name)) + ["--manual"] + options), \
                     patch.object(local.sys, "stderr", new_callable=io.StringIO) as error:
                    with self.assertRaises(SystemExit) as raised:
                        local.main()
                    self.assertEqual(raised.exception.code, 2)
                    self.assertIn("--manual does not use", error.getvalue())


class AcceptanceEvidenceTests(unittest.TestCase):
    def test_renewal_uses_the_supplied_client_for_key_comparisons(self):
        with tempfile.TemporaryDirectory() as name:
            acceptance = local.LocalAcceptance.__new__(local.LocalAcceptance)
            acceptance.args = type("Args", (), {
                "fixture_key": Path("/server.key"), "ca": Path("/mtc-ca.pem"),
                "hostname": "b.example", "client": Path("/mtc-openssl"),
                "container": "test", "library_dir": "/lib",
                "host_root": Path("/host"), "container_root": Path("/work"),
            })()
            acceptance.runtime = Path(name)
            acceptance.provider = Path("/provider.cnf")
            acceptance.fallback = Path("/traditional.pem")
            acceptance.fixture = Path("/mtc.pem")
            acceptance.bad_proof = Path("/bad-proof.pem")
            result = subprocess.CompletedProcess([], 0, "", "")
            with patch.object(local.subprocess, "run", return_value=result) as run, \
                 patch.object(acceptance, "record"):
                acceptance.renewal_cases()
            self.assertEqual(len(run.call_args_list), 4)
            for call in run.call_args_list:
                argv = call.args[0]
                self.assertEqual(argv[argv.index("--openssl") + 1], "/mtc-openssl")
                self.assertEqual(argv[argv.index("--classic-cert") + 1], "/traditional.pem")
                self.assertEqual(argv[argv.index("--host-root") + 1], "/host")
                self.assertEqual(argv[argv.index("--container-root") + 1], "/work")

    def test_mtc_success_requires_verification_and_expected_peer_certificate(self):
        with tempfile.TemporaryDirectory() as name:
            acceptance = local.LocalAcceptance.__new__(local.LocalAcceptance)
            acceptance.args = type("Args", (), {"client": "client", "hostname": "b.example"})()
            acceptance.runtime = Path(name)
            certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
            acceptance.expected = local.fingerprint_pem(certificate)
            acceptance.results = []
            case = local.Probe("mtc", [], True, "mc128-local", True)
            for output, expected in [
                (certificate + "\nVerify return code: 0 (ok)\nmc128-local", True),
                (certificate + "\nmc128-local", False),
                (certificate.replace("AAAA", "AQAA") + "\nVerify return code: 0 (ok)\nmc128-local", False),
            ]:
                with self.subTest(output=output), \
                     patch.object(local.sys, "stdout", new_callable=io.StringIO), \
                     patch.object(local, "run", return_value=subprocess.CompletedProcess([], 0, output, "")):
                    acceptance.probe(1234, case)
                    self.assertEqual(acceptance.results[-1]["pass"], expected)

    def test_non_mtc_candidate_is_rejected(self):
        output = b"    Signature Algorithm: ecdsa-with-SHA256\n    Signature Algorithm: MTC Proof\n"
        with patch("isolated_nginx.command", return_value=output):
            with self.assertRaisesRegex(ValueError, "recognized MTC proof"):
                local.require_mtc_certificate("client", "/candidate")

    def test_corruption_targets_inclusion_proof_and_rejects_empty_proof(self):
        parsed = subprocess.CompletedProcess([], 0, "10:d=1  hl=2 l=  40 prim:  BIT STRING\n", "")
        der = bytearray(60)
        der[27:29] = b"\x00\x01"
        der[29] = 0x42
        with patch.object(local, "run", return_value=parsed):
            local.corrupt_inclusion_proof("client", "/candidate", der)
            self.assertEqual(der[29], 0x43)
            der[27:29] = b"\x00\x00"
            with self.assertRaisesRegex(ValueError, "nonempty MTC inclusion proof"):
                local.corrupt_inclusion_proof("client", "/candidate", der)


if __name__ == "__main__":
    unittest.main()
