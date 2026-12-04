"""Offline publication/CSR safety tests; real TLS is covered by local_integration.py."""
import argparse
import contextlib
import io
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2] / "samples/nginx_mtc/renewal.py"
sys.path.insert(0, str(SOURCE.parent))
spec = importlib.util.spec_from_file_location("renewal", SOURCE)
renewal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renewal)
PUBLIC_CERT = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
PEER_FINGERPRINT = renewal.fingerprint_pem(PUBLIC_CERT)
VERIFIED_RESPONSE = ("Verify return code: 0 (ok)\n" + PUBLIC_CERT
                     + "mtc-renewal-candidate").encode()


class RenewalSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.classic = self.root / "classic.pem"
        self.classic.write_text(PUBLIC_CERT)
        self.args = argparse.Namespace(output=self.root / "bundles", candidate=self.classic,
            classic_cert=self.classic, classic_key=self.root / "key-read-in-place",
            ca=self.root / "ca.pem", hostname="test.example", client="client",
            openssl="openssl", activate=True, directory="https://acme.example/directory",
            email="test@example.com", webroot=self.root / "webroot", lego="lego",
            keep_failed=5, keep_dry_run=5, cert_timeout=renewal.DEFAULT_CERT_TIMEOUT)

    @contextlib.contextmanager
    def server(self, args, stage):
        yield 18443

    def attempt(self, verified=True, spkis=None, probe=None):
        def issue(args, stage):
            (stage / "mtc.pem").write_text("public candidate certificate")
        probe = probe or argparse.Namespace(returncode=0 if verified else 1,
            stderr=b"", stdout=VERIFIED_RESPONSE)
        with patch.object(renewal, "issue", side_effect=issue), \
             patch.object(renewal, "public_spki", side_effect=spkis or [b"same"] * 3), \
             patch.object(renewal, "candidate_server", self.server), \
             patch.object(renewal, "require_mtc_certificate"), \
             patch.object(renewal, "fingerprint", return_value=PEER_FINGERPRINT), \
             patch.object(renewal.subprocess, "run", return_value=probe):
            return renewal.stage_and_verify(self.args)

    def test_dry_run_does_not_publish(self):
        self.args.activate = False
        result = self.attempt()
        self.assertTrue(result["verified"])
        self.assertFalse((self.args.output / "current").exists())
        self.assertEqual(self.args.output.stat().st_mode & 0o777, 0o700)

    def test_verified_candidate_is_atomic_publication(self):
        result = self.attempt()
        current = self.args.output / "current"
        self.assertTrue(current.is_symlink())
        self.assertEqual(current.resolve(), Path(result["candidate"]))
        self.assertFalse(any(Path(result["candidate"]).glob("*.key")))
        self.assertTrue(json.loads((current / "verified.json").read_text())["verified"])

    def test_failed_probe_preserves_previous_pointer(self):
        self.attempt()
        previous = (self.args.output / "current").readlink()
        with self.assertRaisesRegex(RuntimeError, "verification failed"):
            self.attempt(verified=False)
        self.assertEqual((self.args.output / "current").readlink(), previous)

    def test_key_mismatch_cannot_publish(self):
        with self.assertRaisesRegex(ValueError, "SPKI"):
            self.attempt(spkis=[b"key", b"wrong"])
        self.assertFalse((self.args.output / "current").exists())

    def test_issuer_uses_external_csr_never_key_argument(self):
        self.args.candidate = None
        self.args.output.mkdir()
        stage = self.args.output / "candidate"
        stage.mkdir()
        calls = []
        def fake_command(argv, **kwargs):
            calls.append(argv)
            if "--version" in argv:
                return b"lego version 4.28.0 linux/amd64\n"
            if argv[0] == "lego":
                path = self.args.output / "acme-state/certificates"
                path.mkdir(parents=True)
                (path / "test.example.crt").write_text(PUBLIC_CERT)
            return b""
        with patch.object(renewal, "command", side_effect=fake_command):
            renewal.issue(self.args, stage)
        issuer = calls[-1]
        self.assertIn("--csr", issuer)
        self.assertNotIn(str(self.args.classic_key), issuer)
        self.assertIn(str(self.args.classic_key), calls[1])  # openssl reads key in place
        self.assertEqual((stage / "mtc.pem").read_text(), PUBLIC_CERT)
        self.assertEqual((self.args.output / "acme-state").stat().st_mode & 0o777, 0o700)

    def test_certificate_copy_refuses_appended_key(self):
        self.classic.write_text(PUBLIC_CERT + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
        destination = self.root / "published.pem"
        with self.assertRaisesRegex(ValueError, "certificate-only PEM"):
            renewal.copy_certificate(self.classic, destination)
        self.assertFalse(destination.exists())

    def test_wrong_lego_version_is_rejected(self):
        self.args.candidate = None
        for version in ["14.28.0", "104.28.0", "4.28.00", "4.28.0.1", "4.29.0"]:
            with self.subTest(version=version), patch.object(renewal, "command", return_value=(
                    "lego version " + version + " linux/amd64").encode()):
                with self.assertRaisesRegex(ValueError, "v4.28.0"):
                    renewal.issue(self.args, self.root)

    def test_success_exit_without_verification_evidence_cannot_publish(self):
        self.attempt()
        previous = (self.args.output / "current").readlink()
        cases = [(PUBLIC_CERT + "mtc-renewal-candidate").encode(),
                 b"Verify return code: 0 (ok)\nmtc-renewal-candidate",
                 VERIFIED_RESPONSE.replace(b"AAAA", b"AQAA"),
                 VERIFIED_RESPONSE.replace(b"mtc-renewal-candidate", b"wrong HTTP response")]
        for stdout in cases:
            with self.subTest(stdout=stdout):
                probe = argparse.Namespace(returncode=0, stderr=b"", stdout=stdout)
                with self.assertRaises(RuntimeError):
                    self.attempt(probe=probe)
                self.assertEqual((self.args.output / "current").readlink(), previous)

    def test_failed_retention_never_deletes_current(self):
        self.args.keep_failed = 2
        result = self.attempt()
        for _ in range(5):
            with self.assertRaises(RuntimeError):
                self.attempt(verified=False)
        failed = list(self.args.output.glob("candidate-*/FAILED"))
        self.assertEqual(len(failed), 2)
        self.assertEqual((self.args.output / "current").resolve(), Path(result["candidate"]))

    def test_verified_dry_run_retention_preserves_published_history(self):
        older = self.attempt()
        published = self.attempt()
        account = self.args.output / "acme-state"
        account.mkdir()
        (account / "sentinel").write_text("fake test account state")
        self.args.activate = False
        self.args.keep_dry_run = 2
        for _ in range(5):
            self.attempt()
        dry_runs = [p for p in self.args.output.glob("candidate-*/verified.json")
                    if json.loads(p.read_text())["publication_requested"] is False]
        self.assertEqual(len(dry_runs), 2)
        self.assertTrue(Path(published["candidate"]).is_dir())
        self.assertEqual((self.args.output / "current").resolve(), Path(published["candidate"]))
        self.assertTrue(Path(older["candidate"]).is_dir())
        self.assertEqual((account / "sentinel").read_text(), "fake test account state")

    def test_stale_publication_pointer_does_not_block_retry(self):
        self.args.output.mkdir()
        stale = self.args.output / ".current-crash"
        stale.symlink_to("missing-old-candidate")
        self.attempt()
        self.assertFalse(stale.is_symlink())
        self.assertTrue((self.args.output / "current").is_symlink())

    def test_certificates_and_record_synced_before_atomic_publication(self):
        events = []
        fsync, replace = os.fsync, os.replace
        def sync(fd):
            events.append("dir-sync" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file-sync")
            fsync(fd)
        def rename(src, dst):
            events.append("publish")
            replace(src, dst)
        with patch.object(renewal.os, "fsync", side_effect=sync), \
             patch.object(renewal.os, "replace", side_effect=rename):
            self.attempt()
        published = events.index("publish")
        self.assertGreaterEqual(events[:published].count("file-sync"), 3)
        self.assertIn("dir-sync", events[:published])
        self.assertEqual(events[published + 1], "dir-sync")

    def test_failed_publication_sync_restores_previous_pointer(self):
        self.attempt()
        previous = (self.args.output / "current").readlink()
        original = renewal.fsync_directory
        failed = False
        def sync(path):
            nonlocal failed
            if path == self.args.output and not failed:
                failed = True
                raise OSError("simulated directory sync failure")
            original(path)
        with patch.object(renewal, "fsync_directory", side_effect=sync):
            with self.assertRaises(OSError):
                self.attempt()
        self.assertEqual((self.args.output / "current").readlink(), previous)

    def test_dns_labels_and_total_length(self):
        for host in ["a..b", "a" * 64 + ".example", "-a.example", "a-.example", ".a", "a.",
                     ".".join(["a" * 63] * 4)]:
            with self.subTest(host=host):
                self.assertFalse(renewal.valid_hostname(host))
        self.assertTrue(renewal.valid_hostname("a" * 63 + ".example"))

    def test_command_diagnostics_are_private_and_redacted(self):
        from isolated_nginx import command
        private = (b"ERROR cannot parse certificate\\npassword=secret-value\\n"
                   b"-----BEGIN PRIVATE KEY-----\\nQUFB\\n-----END PRIVATE KEY-----\\n"
                   b"opaque=" + b"A" * 80).replace(b"\\n", b"\n")
        result = subprocess.CompletedProcess(["issuer"], 1, b"", private)
        with patch("isolated_nginx.subprocess.run", return_value=result):
            with self.assertRaises(RuntimeError):
                command(["issuer"], log_dir=self.root)
        path = self.root / "diagnostics.log"
        text = path.read_text()
        self.assertIn("cannot parse certificate", text)
        for secret in ["secret-value", "QUFB", "A" * 80]:
            self.assertNotIn(secret, text)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_diagnostics_preserve_paths_and_public_digests_but_not_credentials(self):
        from isolated_nginx import log_diagnostic
        path = "/var/lib/mtc-nginx/candidates/very-long-certificate-name.pem"
        digest = "ab" * 32
        text = f'cannot load certificate "{path}"\npeer_sha256={digest}\npassword={digest}\n'
        log_diagnostic(self.root, text)
        actual = (self.root / "diagnostics.log").read_text()
        self.assertIn(path, actual)
        self.assertIn("peer_sha256=" + digest, actual)
        self.assertNotIn("password=" + digest, actual)
        self.assertIn("password=[redacted]", actual)

    def test_cli_validates_resolved_paths_before_work(self):
        target = self.root / "unsafe;target"
        target.mkdir()
        alias = self.root / "safe-alias"
        alias.symlink_to(target, target_is_directory=True)
        argv = ["renewal.py", "--candidate", str(alias / "cert.pem"),
                "--classic-cert", str(self.classic), "--classic-key", str(self.args.classic_key),
                "--ca", str(self.args.ca), "--hostname", self.args.hostname,
                "--output", str(self.args.output), "--client", "client",
                "--library-dir", "/lib", "--provider-config", str(self.root / "openssl.cnf")]
        with patch.object(sys, "argv", argv), patch.object(renewal, "stage_and_verify") as work, \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exit:
                renewal.main()
        self.assertEqual(exit.exception.code, 2)
        work.assert_not_called()

    def test_issuance_requires_https(self):
        self.args.candidate = None
        self.args.directory = "http://acme.example/directory"
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            renewal.issue(self.args, self.root)

    def fake_processes(self, lego_returncode=0, lego_stderr=b"", lego_effect=None):
        """Fake only the lego/openssl process boundary; issue() and stage_and_verify run for real."""
        lego_calls = []
        def fake_run(argv, **kwargs):
            if "--version" in argv:
                return subprocess.CompletedProcess(argv, 0, b"lego version 4.28.0 linux/amd64\n", b"")
            if argv[0] == "lego":
                lego_calls.append((argv, kwargs))
                if lego_effect:
                    lego_effect()
                return subprocess.CompletedProcess(argv, lego_returncode, b"", lego_stderr)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        return patch.object(renewal.subprocess, "run", side_effect=fake_run), lego_calls

    def write_lego_state(self):
        """Create lego-like private state (0644 files, 0755 dirs) and a public webroot challenge."""
        account = self.args.output / "acme-state/accounts/acme.example/test@example.com"
        keys = account / "keys"
        keys.mkdir(parents=True)
        for directory in [self.args.output / "acme-state", self.args.output / "acme-state/accounts",
                          account, keys]:
            os.chmod(directory, 0o755)
        key = keys / "test@example.com.key"
        key.write_text("account private key")
        os.chmod(key, 0o644)
        certificates = self.args.output / "acme-state/certificates"
        certificates.mkdir()
        os.chmod(certificates, 0o755)
        (certificates / "test.example.crt").write_text(PUBLIC_CERT)
        challenge = self.args.webroot / ".well-known/acme-challenge"
        challenge.mkdir(parents=True)
        for directory in [self.args.webroot, self.args.webroot / ".well-known", challenge]:
            os.chmod(directory, 0o755)
        token = challenge / "http-01-token"
        token.write_text("public challenge response")
        os.chmod(token, 0o644)
        return key, token

    def test_lego_certificate_poll_timeout_is_explicit_and_propagated(self):
        self.args.candidate = None
        self.args.output.mkdir(mode=0o700)
        stage = self.args.output / "candidate"
        stage.mkdir()
        for value in [renewal.DEFAULT_CERT_TIMEOUT, 1200]:
            with self.subTest(value=value):
                self.args.cert_timeout = value
                def write_certificate():
                    certificates = self.args.output / "acme-state/certificates"
                    certificates.mkdir(parents=True, exist_ok=True)
                    (certificates / "test.example.crt").write_text(PUBLIC_CERT)
                fake, lego_calls = self.fake_processes(lego_effect=write_certificate)
                with fake:
                    renewal.issue(self.args, stage)
                [(argv, kwargs)] = lego_calls
                self.assertEqual(argv[argv.index("--cert.timeout") + 1], str(value))
                self.assertEqual(kwargs["timeout"], value + renewal.LEGO_PROCESS_MARGIN)
        self.assertEqual(renewal.DEFAULT_CERT_TIMEOUT, 300)
        self.assertEqual(renewal.DEFAULT_CERT_TIMEOUT + renewal.LEGO_PROCESS_MARGIN, 900)

    def test_issuer_timeout_preserves_previous_pointer(self):
        self.attempt()
        previous = (self.args.output / "current").readlink()
        self.args.candidate = None
        stderr = (b"Wait for certificate [timeout: 300s, interval: 500ms]\n"
                  b"Could not obtain certificates:\n"
                  b"\terror: one or more domains had a problem:\n"
                  b"test.example: certificate: time limit exceeded\n")
        fake, lego_calls = self.fake_processes(lego_returncode=1, lego_stderr=stderr)
        with fake, patch.object(renewal, "candidate_server") as server:
            with self.assertRaisesRegex(RuntimeError, "lego failed"):
                renewal.stage_and_verify(self.args)
        server.assert_not_called()
        [(argv, _)] = lego_calls
        self.assertEqual(argv[argv.index("--cert.timeout") + 1], str(renewal.DEFAULT_CERT_TIMEOUT))
        self.assertEqual((self.args.output / "current").readlink(), previous)
        failed = list(self.args.output.glob("candidate-*/FAILED"))
        self.assertEqual(len(failed), 1)
        self.assertFalse((failed[0].parent / "mtc.pem").exists())

    def test_lego_state_keys_are_private_while_webroot_challenges_stay_public(self):
        self.args.candidate = None
        self.args.output.mkdir(mode=0o700)
        stage = self.args.output / "candidate"
        stage.mkdir()
        self.args.classic_key.write_text("classic private key read in place")
        os.chmod(self.args.classic_key, 0o644)
        self.args.webroot.mkdir()
        key, token = self.write_lego_state()
        fake, _ = self.fake_processes(lego_effect=lambda: None)
        with fake:
            renewal.issue(self.args, stage)
        state = self.args.output / "acme-state"
        self.assertEqual(state.stat().st_mode & 0o777, 0o700)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(key.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual((state / "certificates").stat().st_mode & 0o777, 0o700)
        self.assertEqual((state / "certificates/test.example.crt").stat().st_mode & 0o777, 0o600)
        self.assertEqual(token.stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.args.webroot / ".well-known/acme-challenge").stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.args.classic_key.stat().st_mode & 0o777, 0o644)
        self.assertEqual((stage / "mtc.pem").read_text(), PUBLIC_CERT)

    def test_failed_lego_run_still_tightens_new_account_keys(self):
        self.args.candidate = None
        self.args.output.mkdir(mode=0o700)
        self.args.webroot.mkdir()
        key, token = self.write_lego_state()
        fake, _ = self.fake_processes(lego_returncode=1, lego_stderr=b"time limit exceeded")
        stage = self.args.output / "candidate"
        stage.mkdir()
        with fake, self.assertRaisesRegex(RuntimeError, "lego failed"):
            renewal.issue(self.args, stage)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(token.stat().st_mode & 0o777, 0o644)

    def test_acme_state_symlink_is_rejected(self):
        state = self.root / "acme-state"
        state.mkdir()
        os.chmod(self.classic, 0o644)
        (state / "escape").symlink_to(self.classic)
        with self.assertRaisesRegex(ValueError, "symlink"):
            renewal.protect_acme_state(state)
        self.assertEqual(self.classic.stat().st_mode & 0o777, 0o644)

    def test_acme_state_root_symlink_is_rejected_without_chmod(self):
        outside = self.root / "outside"
        outside.mkdir()
        key = outside / "production.key"
        key.write_text("k")
        os.chmod(key, 0o644)
        os.chmod(outside, 0o755)
        link = self.root / "acme-link"
        link.symlink_to(outside)
        with self.assertRaises(OSError):
            renewal.protect_acme_state(link)
        self.args.candidate = None
        self.args.output = self.root / "out-link"
        self.args.output.mkdir()
        (self.args.output / "acme-state").symlink_to(outside)
        stage = self.args.output / "candidate"
        stage.mkdir()
        fake, _ = self.fake_processes(lego_effect=lambda: None)
        with fake, self.assertRaisesRegex(ValueError, "symlink"):
            renewal.issue(self.args, stage)
        self.assertEqual(key.stat().st_mode & 0o777, 0o644)
        self.assertEqual(outside.stat().st_mode & 0o777, 0o755)

    def test_acme_state_protection_sets_private_modes(self):
        state = self.root / "acme-state"
        (state / "accounts").mkdir(parents=True)
        f = state / "accounts" / "k"
        f.write_text("x")
        os.chmod(f, 0o644)
        os.chmod(state / "accounts", 0o755)
        renewal.protect_acme_state(state)
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)
        self.assertEqual((state / "accounts").stat().st_mode & 0o777, 0o700)

    def test_acme_state_rejects_hard_links_and_fifos(self):
        state = self.root / "acme-state"
        state.mkdir()
        os.chmod(self.classic, 0o644)
        os.link(self.classic, state / "hard")
        with self.assertRaisesRegex(ValueError, "hard link"):
            renewal.protect_acme_state(state)
        self.assertEqual(self.classic.stat().st_mode & 0o777, 0o644)
        os.unlink(state / "hard")
        os.mkfifo(state / "fifo")
        with self.assertRaisesRegex(ValueError, "special file"):
            renewal.protect_acme_state(state)

    def cli_argv(self, *extra):
        return ["renewal.py", "--classic-cert", str(self.classic), "--classic-key", str(self.args.classic_key),
                "--ca", str(self.args.ca), "--hostname", self.args.hostname, "--output", str(self.args.output),
                "--client", "client", "--library-dir", "/lib",
                "--provider-config", str(self.root / "openssl.cnf"), *extra]

    def test_cli_cert_timeout_defaults_to_300_and_rejects_non_positive_values(self):
        with patch.object(sys, "argv", self.cli_argv()), patch.object(renewal, "stage_and_verify",
                return_value={}) as work, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(renewal.main(), 0)
        self.assertEqual(work.call_args.args[0].cert_timeout, 300)
        for value in ["0", "-5", "1e3", "1000000"]:
            with self.subTest(value=value), patch.object(sys, "argv", self.cli_argv("--cert-timeout", value)), \
                 patch.object(renewal, "stage_and_verify") as work, contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exit:
                    renewal.main()
                self.assertEqual(exit.exception.code, 2)
                work.assert_not_called()


if __name__ == "__main__":
    unittest.main()
