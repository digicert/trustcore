#!/usr/bin/env python3
"""Local-only AL2023 nginx / issued-MTC acceptance; never connects to a VM."""
import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

SAMPLES = Path(__file__).resolve().parents[2] / "samples/nginx_mtc"
sys.path.insert(0, str(SAMPLES))
from isolated_nginx import (NginxRunner, add_path_mapping_arguments, cert_der, command, fingerprint, isolated_nginx,
                            fingerprint_pem, require_mtc_certificate, safe_config_value,
                            valid_hostname, validate_path_mapping, write_provider_config)


def run(argv, **kwargs):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, **kwargs)


FALLBACK_BACKDATE = timedelta(minutes=5)


def write_fallback_certificate(client, key, hostname, output, scratch):
    now = datetime.now(timezone.utc)
    start = (now - FALLBACK_BACKDATE).strftime("%y%m%d%H%M%SZ")
    end = (now + timedelta(days=1)).strftime("%y%m%d%H%M%SZ")
    csr = scratch / "fallback.csr"
    config = scratch / "fallback-ca.cnf"
    index = scratch / "fallback-index.txt"
    serial = scratch / "fallback-serial"
    for value in [scratch, hostname]:
        safe_config_value(value)
    index.touch()
    serial.write_text("01\n")
    config.write_text(f"""[ca]
default_ca = fallback
[fallback]
database = {index}
new_certs_dir = {scratch}
serial = {serial}
default_md = default
policy = policy_any
unique_subject = no
[policy_any]
commonName = supplied
[fallback_ext]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical,CA:TRUE
subjectAltName = DNS:{hostname}
""")
    command([str(client), "req", "-new", "-config", "/dev/null", "-key", str(key),
             "-subj", "/CN=" + hostname, "-out", str(csr)], log_dir=scratch)
    command([str(client), "ca", "-batch", "-selfsign", "-config", str(config),
             "-keyfile", str(key), "-in", str(csr), "-out", str(output),
             "-startdate", start, "-enddate", end, "-extensions", "fallback_ext",
             "-notext"], log_dir=scratch)


def pem(data):
    return "-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(data).decode() + "-----END CERTIFICATE-----\n"


def landmark_serial_environment_name(client, certificate, log_dir=None):
    output = command([str(client), "x509", "-in", str(certificate), "-noout", "-serial"],
                     log_dir=log_dir).decode("ascii").strip()
    match = re.fullmatch(r"serial=([0-9A-Fa-f]{2,16})", output)
    if not match or (len(match.group(1)) % 2):
        raise ValueError("certificate serial is not a bounded MTC serial")
    serial_number = int(match.group(1), 16)
    log_number = serial_number >> 48
    if not 1 <= log_number <= 65535:
        raise ValueError("certificate serial does not contain a valid MTC log number")
    return "MTC_LANDMARK_" + match.group(1).upper()


def corrupt_inclusion_proof(client, certificate, der):
    parsed = run([str(client), "asn1parse", "-in", str(certificate), "-i"])
    if parsed.returncode:
        raise RuntimeError("Cannot locate the MTC proof in the certificate")
    match = re.search(r"(?m)^\s*(\d+):d=1\s+hl=\s*(\d+)\s+l=\s*(\d+)\s+prim:\s+BIT STRING", parsed.stdout)
    if not match:
        raise ValueError("Certificate signature BIT STRING not found")
    offset, header, length = map(int, match.groups())
    start = offset + header
    end = start + length
    if end > len(der) or length < 18 or der[start] != 0:
        raise ValueError("Unsupported MTC proof encoding")
    proof = start + 1
    extensions = int.from_bytes(der[proof:proof + 2], "big")
    size_at = proof + 2 + extensions + 12
    if size_at + 2 > end:
        raise ValueError("Truncated MTC inclusion proof length")
    size = int.from_bytes(der[size_at:size_at + 2], "big")
    if size == 0 or size_at + 2 + size > end:
        raise ValueError("A nonempty MTC inclusion proof is required for this test")
    der[size_at + 2] ^= 1


@dataclass
class Probe:
    name: str
    extra: list
    success: bool = False
    marker: str = None
    mtc: bool = False
    certificate: Path = None
    early_data_limit: int = 0
    require_ticket: bool = False
    handshake_only: bool = False
    forbid_tickets: bool = True


class LocalAcceptance:
    def __init__(self, args):
        self.args = args
        args.runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(args.runtime_dir, 0o700)
        self.runtime = Path(tempfile.mkdtemp(prefix="mc128-", dir=args.runtime_dir)).resolve()
        self.expected = fingerprint(args.fixture_cert)
        self.landmark_cert = None
        self.landmark_variable_name = None
        self.results = []
        self.provider = write_provider_config(self.runtime)
        self.runner = NginxRunner(container=args.container, library_dir=args.library_dir,
                                  provider_config=self.provider, host_root=args.host_root,
                                  container_root=args.container_root)
        self.strict = ["-mtc_cas", str(args.ca), "-verify_hostname", args.hostname,
                       "-verify_return_error", "-showcerts"]

    def prepare_fixtures(self):
        args = self.args
        require_mtc_certificate(args.client, args.fixture_cert, log_dir=self.runtime)
        if args.landmark_cert is not None:
            self.landmark_cert = args.landmark_cert.resolve()
            require_mtc_certificate(args.client, self.landmark_cert, log_dir=self.runtime)
            self.landmark_variable_name = landmark_serial_environment_name(
                args.client, self.landmark_cert, log_dir=self.runtime)
        leaf = bytearray(cert_der(args.fixture_cert))
        self.fixture = self.runtime / "issued.pem"
        self.fixture.write_text(pem(leaf))
        dates = run([str(args.client), "x509", "-in", str(self.fixture), "-noout", "-enddate"])
        if dates.returncode or not dates.stdout.startswith("notAfter="):
            raise RuntimeError("Cannot read the MTC certificate expiration")
        expiry = datetime.strptime(dates.stdout.strip()[len("notAfter="):], "%b %d %H:%M:%S %Y %Z")
        self.expired_time = str(int((expiry.replace(tzinfo=timezone.utc) + timedelta(seconds=1)).timestamp()))
        self.fallback = self.runtime / "traditional.pem"
        write_fallback_certificate(args.client, args.fixture_key, args.hostname, self.fallback, self.runtime)
        ca = bytearray(cert_der(args.ca))
        pubkey = run([str(args.client), "x509", "-in", str(args.ca), "-pubkey", "-noout"])
        if pubkey.returncode:
            raise RuntimeError("Cannot read CA public key")
        spki = base64.b64decode(pubkey.stdout.split("-----BEGIN PUBLIC KEY-----")[1]
                                .split("-----END PUBLIC KEY-----")[0])
        offset = ca.find(spki)
        if offset < 0:
            raise RuntimeError("Cannot locate CA public key for negative test")
        ca[offset + len(spki) - 1] ^= 1
        self.wrong_ca = self.runtime / "wrong-ca.pem"
        self.wrong_ca.write_text(pem(ca))
        corrupt_inclusion_proof(args.client, self.fixture, leaf)
        self.bad_proof = self.runtime / "invalid-proof.pem"
        self.bad_proof.write_text(pem(leaf))

    def record(self, name, ok, **fields):
        self.results.append(dict(case=name, **fields, **{"pass": bool(ok)}))
        print(("PASS " if ok else "FAIL ") + name, flush=True)

    def probe(self, port, case):
        args = self.args
        argv = [str(args.client), "s_client", "-connect", f"127.0.0.1:{port}",
                "-tls1_3", "-servername", args.hostname, "-ign_eof",
                "-no-CAfile", "-no-CApath", "-no-CAstore"] + case.extra
        if case.handshake_only:
            p = self.ticket_probe(argv)
        else:
            p = run(argv, input=f"GET / HTTP/1.0\r\nHost: {args.hostname}\r\n\r\n")
        output = p.stdout + p.stderr
        limits = [int(n) for n in re.findall(r"Max Early Data: (\d+)", output)]
        ticket_messages = output.count("Post-Handshake New Session Ticket arrived")
        output = re.sub(r"(?ms)^SSL-Session:\n.*?^---\n", "[TLS session details omitted]\n", output)
        (self.runtime / (case.name + ".log")).write_text(output)
        ok = (p.returncode == 0) == case.success
        if case.success:
            ok &= all(n == case.early_data_limit for n in limits)
            if case.require_ticket:
                ok &= bool(limits) and ticket_messages > 0
            if case.forbid_tickets:
                ok &= not limits and ticket_messages == 0
        if case.marker:
            ok &= case.marker in output
        if case.mtc:
            try:
                expected_mtc = (fingerprint(case.certificate) if case.certificate
                                else self.expected)
                ok &= "Verify return code: 0 (ok)" in output and fingerprint_pem(output) == expected_mtc
            except (IndexError, ValueError):
                ok = False
        if case.certificate:
            try:
                ok &= fingerprint_pem(output) == fingerprint(case.certificate)
            except (IndexError, ValueError):
                ok = False
        self.record(case.name, ok, exit_code=p.returncode, expected_success=case.success,
                    advertised_early_data=limits, session_ticket_messages=ticket_messages)

    def ticket_probe(self, argv):
        # This case checks a freshly authenticated connection's advertised
        # ticket limit, not a resumed 0-RTT application-data exchange. Keep
        # stdin open until a real post-handshake ticket has arrived, then end
        # cleanly. Session secrets are transient/private and always removed.
        session = self.runtime / "transient-ticket.pem"
        process = subprocess.Popen(argv + ["-no_ign_eof", "-sess_out", str(session)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and process.poll() is None:
                if session.exists() and session.stat().st_size:
                    break
                time.sleep(.02)
            else:
                raise RuntimeError("no advertised session ticket received")
            stdout, stderr = process.communicate(input="", timeout=10)
            return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            session.unlink(missing_ok=True)

    def serve_cases(self, name, certificate, cases, directives="", tickets=False,
                    additional_certificates=None):
        pairs = [(self.fallback, self.args.fixture_key)]
        if certificate:
            pairs.append((certificate, self.args.fixture_key))
        for additional_certificate in additional_certificates or []:
            pairs.append((additional_certificate, self.args.fixture_key))
        with isolated_nginx(self.runtime / name, self.runner, self.args.hostname, pairs,
                            directives=directives, tickets=tickets) as port:
            for case in cases:
                self.probe(port, case)

    def landmark_cases(self):
        if self.landmark_cert is None:
            return

        required_environment = ["MTC_CA_ID", "MTC_LOG", "MTC_LANDMARKS", "MTC_SUBTREES"]
        missing = [name for name in required_environment if not os.environ.get(name)]
        if missing:
            raise RuntimeError("landmark integration requires " + ", ".join(missing))

        ca_id = os.environ["MTC_CA_ID"]
        log_number = os.environ["MTC_LOG"]
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", ca_id) or not re.fullmatch(r"[1-9][0-9]*", log_number):
            raise ValueError("MTC_CA_ID and MTC_LOG must be decimal OID components")

        current_landmarks = Path(os.environ["MTC_LANDMARKS"]).resolve()
        current_subtrees = Path(os.environ["MTC_SUBTREES"]).resolve()
        stale_landmarks = self.runtime / "stale-landmarks.txt"
        stale_subtrees = self.runtime / "stale-subtrees.txt"
        stale_landmarks.write_text("0\n0 0\n")
        stale_subtrees.write_text("")

        def trust_options(landmarks, subtrees):
            return ["-mtc_landmarks", f"{ca_id}:{log_number}:{landmarks}",
                    "-mtc_subtrees", str(subtrees)]

        def serve_with_value(name, value, landmarks, subtrees, expected_certificate):
            had_previous = self.landmark_variable_name in os.environ
            previous = os.environ.get(self.landmark_variable_name)
            if value is None:
                os.environ.pop(self.landmark_variable_name, None)
            else:
                os.environ[self.landmark_variable_name] = value
            try:
                probe = Probe(name, self.strict + trust_options(landmarks, subtrees),
                              True, "mc128-local", True, certificate=expected_certificate)
                self.serve_cases(name, self.fixture, [probe],
                                 additional_certificates=[self.landmark_cert])
            finally:
                if had_previous:
                    os.environ[self.landmark_variable_name] = previous
                else:
                    os.environ.pop(self.landmark_variable_name, None)

        serve_with_value("landmark-current", "1", current_landmarks, current_subtrees,
                         self.landmark_cert)
        serve_with_value("landmark-stale-fallback", "1", stale_landmarks, stale_subtrees,
                         self.fixture)
        serve_with_value("landmark-missing-fallback", None, current_landmarks,
                         current_subtrees, self.fixture)
        serve_with_value("landmark-invalid-fallback", "not-a-number", current_landmarks,
                         current_subtrees, self.fixture)

    def tls_cases(self):
        args, strict = self.args, self.strict
        crypto_error = "Merkle Tree Certificate subtree is not trusted"
        cases = [
            Probe("issued-mtc", strict, True, "mc128-local", True),
            Probe("wrong-hostname", ["-mtc_cas", str(args.ca), "-verify_hostname", "wrong.invalid",
                  "-verify_return_error"], marker="hostname mismatch"),
            Probe("wrong-ca-key", ["-mtc_cas", str(self.wrong_ca), "-verify_hostname", args.hostname,
                  "-verify_return_error"], marker=crypto_error),
            Probe("expired", strict + ["-attime", self.expired_time], marker="expired"),
            Probe("traditional-fallback", ["-CAfile", str(self.fallback), "-verify_return_error",
                  "-verify_hostname", args.hostname, "-showcerts"], True, certificate=self.fallback),
        ]
        self.serve_cases("dual", self.fixture, cases)
        self.serve_cases("traditional", None, [Probe("mtc-trust-rejects-traditional",
                        strict, marker="self-signed certificate")])
        self.serve_cases("bad-proof", self.bad_proof, [Probe("invalid-proof", strict, marker=crypto_error)])
        self.landmark_cases()
        if args.early_data:
            self.serve_cases("tickets-on-early-data-off", self.fixture,
                            [Probe("tickets-enabled", strict, True, "mc128-local", True,
                                   require_ticket=True, forbid_tickets=False)], tickets=True)
            self.serve_cases("early-data-on", self.fixture,
                            [Probe("early-data-enabled", strict, True, mtc=True,
                                   early_data_limit=16384, require_ticket=True,
                                   handshake_only=True, forbid_tickets=False)], "ssl_early_data on;", tickets=True)
    def renewal_cases(self):
        args = self.args
        output = self.runtime / "renewal"
        base = [sys.executable, str(SAMPLES / "renewal.py"), "--classic-cert", str(self.fallback),
                "--classic-key", str(args.fixture_key), "--ca", str(args.ca),
                "--hostname", args.hostname, "--output", str(output), "--client", str(args.client),
                "--openssl", str(args.client),
                "--provider-config", str(self.provider), "--container", args.container,
                "--library-dir", args.library_dir]
        if args.host_root is not None:
            base += ["--host-root", str(args.host_root), "--container-root", str(args.container_root)]
        cases = [("renewal-dry-run", self.fixture, False, True),
                 ("renewal-activate", self.fixture, True, True),
                 ("renewal-bad-proof", self.bad_proof, True, False),
                 ("renewal-traditional", self.fallback, True, False)]
        for name, candidate, activate, success in cases:
            pointer = output / "current"
            before = str(pointer.readlink()) if pointer.is_symlink() else None
            p = subprocess.run(base + ["--candidate", str(candidate)] + (["--activate"] if activate else []),
                               capture_output=True, text=True, timeout=90)
            (self.runtime / (name + ".log")).write_text(p.stdout + p.stderr)
            after = str(pointer.readlink()) if pointer.is_symlink() else None
            ok = (p.returncode == 0) == success
            ok &= (before == after) if not activate or not success else (
                after != before and (pointer / "verified.json").is_file())
            self.record(name, ok, exit_code=p.returncode, expected_success=success,
                        pointer_preserved=before == after)

    def execute(self):
        self.prepare_fixtures()
        self.tls_cases()
        self.renewal_cases()
        report = dict(runtime=str(self.runtime), peer_der_sha256=self.expected,
                      results=self.results,
                      **{"pass": all(x["pass"] for x in self.results)})
        self.args.output.write_text(json.dumps(report, indent=2) + "\n")
        print("Evidence:", self.args.output, "logs:", self.runtime)
        return 0 if report["pass"] else 1


def serve_manual(args):
    certificates = [args.fixture_cert.resolve()] + [cert.resolve() for cert in args.additional_cert]
    expected = [(cert, fingerprint(cert)) for cert in certificates]
    args.runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(args.runtime_dir, 0o700)
    runtime = Path(tempfile.mkdtemp(prefix="manual-", dir=args.runtime_dir)).resolve()
    runner = NginxRunner(container=args.container, library_dir=args.library_dir,
                        provider_config=write_provider_config(runtime), host_root=args.host_root,
                        container_root=args.container_root)
    pairs = [(cert, args.fixture_key.resolve()) for cert in certificates]
    print("Runtime/log directory:", runtime, flush=True)
    for cert, digest in expected:
        print(f"Expected certificate SHA-256: {digest} ({cert})", flush=True)
    with isolated_nginx(runtime, runner, args.hostname, pairs, port=args.port) as port:
        print(f"READY: 127.0.0.1:{port}", flush=True)
        print("Manual server only; no verification or acceptance tests have run.", flush=True)
        print("Connect from another terminal; press Ctrl+C here to stop.", flush=True)
        try:
            signal.pause()
        except KeyboardInterrupt:
            print("Stopping manual server.", flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manual", action="store_true",
                        help="serve supplied certificates for manual client testing; Ctrl+C stops nginx")
    parser.add_argument("--port", type=int, help="fixed loopback port for manual mode (default: automatic)")
    parser.add_argument("--client", type=Path)
    parser.add_argument("--container", required=True)
    add_path_mapping_arguments(parser)
    parser.add_argument("--library-dir", required=True)
    parser.add_argument("--fixture-cert", type=Path, required=True)
    parser.add_argument("--landmark-cert", type=Path,
                        help="optional landmark-relative fixture; enables four landmark selection cases")
    parser.add_argument("--additional-cert", type=Path, action="append", default=[],
                        help="additional certificate using --fixture-key (manual mode only; repeatable)")
    parser.add_argument("--fixture-key", type=Path, required=True)
    parser.add_argument("--ca", type=Path)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--early-data", action="store_true", help="test tickets and early-data advertisement in a 0-RTT build")
    args = parser.parse_args()
    validate_path_mapping(parser, args)
    if args.manual:
        if any([args.client, args.ca, args.output, args.early_data, args.landmark_cert]):
            parser.error("--manual does not use automated test options")
    else:
        if args.port is not None:
            parser.error("--port requires --manual")
        if args.additional_cert:
            parser.error("--additional-cert requires --manual")
        for name in ["client", "ca", "output"]:
            if getattr(args, name) is None:
                parser.error("--" + name + " is required for automated acceptance tests")
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not valid_hostname(args.hostname):
        parser.error("invalid DNS hostname")
    for value in [args.library_dir, args.fixture_cert, args.fixture_key, args.ca, args.runtime_dir,
                  args.landmark_cert, *args.additional_cert]:
        if value is not None:
            safe_config_value(value)
    if args.manual:
        return serve_manual(args)
    args.client = args.client.resolve()
    return LocalAcceptance(args).execute()


if __name__ == "__main__":
    raise SystemExit(main())
