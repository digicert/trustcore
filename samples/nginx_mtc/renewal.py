#!/usr/bin/env python3
"""Verify a same-key MTC renewal locally; optionally publish output/current.

No SSH, production reload, systemd writes, key copies or verification bypass.
Failed candidates are private, redacted and bounded; live activation is gated.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from isolated_nginx import (NginxRunner, add_path_mapping_arguments, command, fingerprint, fingerprint_pem,
                            isolated_nginx, log_diagnostic, require_mtc_certificate,
                            safe_config_value, valid_hostname, validate_path_mapping)

# lego's own certificate poll defaults to 30s and expired after successful HTTP-01
# validation in staging (MC-172); the same request issued in ~77s with 300s.
DEFAULT_CERT_TIMEOUT = 300
# Process-level limit for lego; leaves 600s on top of the certificate poll for ACME work.
LEGO_PROCESS_MARGIN = 600


def positive_seconds(text):
    if not re.fullmatch(r"[1-9][0-9]{0,5}", text):
        raise argparse.ArgumentTypeError("must be a positive integer number of seconds")
    return int(text)


def _protect_directory_fd(dir_fd):
    os.fchmod(dir_fd, 0o700)
    for name in os.listdir(dir_fd):
        try:
            entry = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(entry.st_mode):
            raise ValueError("unexpected symlink in ACME account state")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        if stat.S_ISDIR(entry.st_mode):
            child = os.open(name, flags | os.O_DIRECTORY, dir_fd=dir_fd)
            try:
                _protect_directory_fd(child)
            finally:
                os.close(child)
        elif not stat.S_ISREG(entry.st_mode) or entry.st_nlink > 1:
            raise ValueError("unexpected special file or hard link in ACME account state")
        else:
            child = os.open(name, flags, dir_fd=dir_fd)
            try:
                os.fchmod(child, 0o600)
            finally:
                os.close(child)


def protect_acme_state(state):
    """Keep lego's account/certificate state private; never touch the webroot.

    Symlink-safe: the root and every entry are opened with O_NOFOLLOW and changed
    through file descriptors, so nothing outside the state tree can be modified.
    """
    root = os.open(os.fspath(state), os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        _protect_directory_fd(root)
    finally:
        os.close(root)


def public_spki(openssl, certificate=None, key=None, log_dir=None):
    if certificate:
        pem = command([openssl, "x509", "-in", str(certificate), "-noout", "-pubkey"], log_dir=log_dir)
        return command([openssl, "pkey", "-pubin", "-outform", "DER"], input=pem, log_dir=log_dir)
    return command([openssl, "pkey", "-in", str(key), "-pubout", "-outform", "DER"], log_dir=log_dir)


def copy_certificate(source, destination):
    data = source.read_bytes()
    if not re.fullmatch(rb"\s*(?:-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+", data):
        raise ValueError("certificate-only PEM required")
    destination.write_bytes(data)


def issue(args, stage):
    if args.candidate:
        copy_certificate(args.candidate, stage / "mtc.pem")
        return
    if not all([args.directory, args.email, args.webroot]):
        raise ValueError("issuance requires --directory, --email and --webroot")
    if not args.directory.startswith("https://"):
        raise ValueError("ACME directory must use HTTPS")
    version = command([args.lego, "--version"], log_dir=stage).decode()
    if not re.search(r"(?m)^lego version (?:v)?4\.28\.0(?:\s|/|$)", version):
        raise ValueError("lego v4.28.0 required; other versions need revalidation")
    csr = stage / "request.csr"
    command([args.openssl, "req", "-new", "-key", str(args.classic_key),
             "-subj", "/CN=" + args.hostname, "-addext",
             "subjectAltName=DNS:" + args.hostname, "-out", str(csr)], log_dir=stage)
    state = args.output / "acme-state"
    if state.is_symlink():
        raise ValueError("ACME account state root must not be a symlink")
    state.mkdir(mode=0o700, exist_ok=True)
    protect_acme_state(state)
    try:
        command([args.lego, "--path", str(state), "--server", args.directory,
                 "--email", args.email, "--accept-tos", "--http",
                 "--http.webroot", str(args.webroot), "--csr", str(csr),
                 "--cert.timeout", str(args.cert_timeout), "run"],
                timeout=args.cert_timeout + LEGO_PROCESS_MARGIN, log_dir=stage)
    finally:
        # lego writes new keys with ordinary modes; tighten them even when issuance fails.
        protect_acme_state(state)
    copy_certificate(state / "certificates" / (args.hostname + ".crt"), stage / "mtc.pem")


def candidate_server(args, stage):
    runner = NginxRunner(args.nginx, args.container, args.library_dir, args.provider_config,
                         args.host_root, args.container_root)
    return isolated_nginx(stage, runner, args.hostname,
                          [(stage / "classic.pem", args.classic_key),
                           (stage / "mtc.pem", args.classic_key)], body="mtc-renewal-candidate")


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_record(stage, result):
    fd = os.open(stage / "verified.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    # Certificate bytes as well as the verification record must be durable.
    for name in ["mtc.pem", "classic.pem"]:
        with (stage / name).open("rb") as cert:
            os.fsync(cert.fileno())
    fsync_directory(stage)


def publish(output, stage):
    current = output / "current"
    previous = current.readlink() if current.is_symlink() else None
    if current.exists() and previous is None:
        raise ValueError("refusing to replace a non-symlink current path")
    # A unique name tolerates stale crash remnants; no deterministic filename.
    fd, name = tempfile.mkstemp(prefix=".current-", dir=output)
    os.close(fd)
    temporary = Path(name)
    temporary.unlink()
    try:
        temporary.symlink_to(stage.name, target_is_directory=True)
        os.replace(temporary, current)
        try:
            fsync_directory(output)
        except OSError:
            # A publication that cannot be made durable must not leave the
            # caller's previous active pointer replaced by a failed candidate.
            if previous is None:
                current.unlink()
            else:
                temporary.symlink_to(previous, target_is_directory=True)
                os.replace(temporary, current)
            fsync_directory(output)
            raise
    finally:
        temporary.unlink(missing_ok=True)


def cleanup_candidates(output, keep_failed, keep_dry_run):
    """Bound failed and verified dry-run history; keep current/published/account state."""
    current = (output / "current").resolve()
    failed = [p for p in output.glob("candidate-*") if not p.is_symlink()
              and p.is_dir() and (p / "FAILED").is_file() and p.resolve() != current]
    failed.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
    for path in failed[keep_failed:]:
        shutil.rmtree(path)
    dry_runs = []
    for path in output.glob("candidate-*"):
        if path.is_symlink() or not path.is_dir() or path.resolve() == current or (path / "FAILED").exists():
            continue
        try:
            record = json.loads((path / "verified.json").read_text())
        except (OSError, ValueError):
            continue  # Unknown/crash state is not proof this is a verified dry-run.
        if record.get("verified") is True and record.get("publication_requested") is False:
            dry_runs.append(path)
    dry_runs.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
    for path in dry_runs[keep_dry_run:]:
        shutil.rmtree(path)
    # These are reserved private temporary pointer names, never the live pointer.
    for path in output.glob(".current-*"):
        if path.is_symlink() or path.is_file():
            path.unlink()


def verify_candidate(args, stage, expected):
    with candidate_server(args, stage) as port:
        p = subprocess.run([args.client, "s_client", "-connect", f"127.0.0.1:{port}",
            "-servername", args.hostname, "-verify_hostname", args.hostname,
            "-tls1_3", "-mtc_cas", str(args.ca), "-verify_return_error",
            "-no-CAfile", "-no-CApath", "-no-CAstore", "-showcerts", "-ign_eof"],
            input=b"GET / HTTP/1.0\r\n\r\n",
            capture_output=True, timeout=30)
        try:
            peer = fingerprint_pem(p.stdout.decode())
        except (IndexError, ValueError, UnicodeDecodeError):
            peer = None
        if p.returncode or b"Verify return code: 0 (ok)" not in p.stdout or peer != expected:
            log_diagnostic(stage, p.stderr)
            raise RuntimeError("candidate MTC cryptographic verification failed")
        if b"mtc-renewal-candidate" not in p.stdout:
            log_diagnostic(stage, p.stderr)
            raise RuntimeError("candidate did not serve the expected HTTP response")


def stage_and_verify(args):
    if not valid_hostname(args.hostname):
        raise ValueError("hostname must have valid DNS labels (63 chars, 253 total)")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(args.output, 0o700)
    lockfd = os.open(args.output / ".renewal.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lockfd, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.keep_failed < 1 or args.keep_dry_run < 1:
            raise ValueError("retention limits must be positive")
        cleanup_candidates(args.output, args.keep_failed, args.keep_dry_run)
        stage = Path(tempfile.mkdtemp(prefix="candidate-", dir=args.output))
        try:
            issue(args, stage)
            copy_certificate(args.classic_cert, stage / "classic.pem")
            spki = public_spki(args.openssl, key=args.classic_key, log_dir=stage)
            if any(public_spki(args.openssl, certificate=cert, log_dir=stage) != spki
                   for cert in [stage / "mtc.pem", stage / "classic.pem"]):
                raise ValueError("classic, MTC and key SPKI must all match")
            require_mtc_certificate(args.client, stage / "mtc.pem", log_dir=stage)
            expected = fingerprint(stage / "mtc.pem")
            verify_candidate(args, stage, expected)
            result = {"verified": True, "publication_requested": bool(args.activate),
                      "candidate": str(stage), "peer_sha256": expected,
                      "ca_sha256": fingerprint(args.ca), "hostname": args.hostname}
            durable_record(stage, result)
            if args.activate:
                publish(args.output, stage)
            return dict(result, activated=bool(args.activate))
        except Exception as exc:
            log_diagnostic(stage, str(exc))
            (stage / "FAILED").write_text("Candidate failed; inspect private redacted diagnostics.\n")
            raise
        finally:
            cleanup_candidates(args.output, args.keep_failed, args.keep_dry_run)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, help="existing issued certificate; no ACME call")
    parser.add_argument("--classic-cert", type=Path, required=True)
    parser.add_argument("--classic-key", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--nginx", default="/usr/sbin/nginx")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--library-dir", required=True)
    parser.add_argument("--provider-config", type=Path, required=True)
    parser.add_argument("--container", help="LOCAL Podman test container only")
    add_path_mapping_arguments(parser)
    parser.add_argument("--activate", action="store_true", help="update local current pointer only; no reload")
    parser.add_argument("--keep-failed", type=int, default=5, help="retain latest N failed candidates (default 5)")
    parser.add_argument("--keep-dry-run", type=int, default=5, help="retain latest N verified dry-runs (default 5)")
    parser.add_argument("--lego", default="lego")
    parser.add_argument("--directory", help="HTTPS MTC ACME directory; used only without --candidate")
    parser.add_argument("--email")
    parser.add_argument("--webroot", type=Path)
    parser.add_argument("--cert-timeout", type=positive_seconds, default=DEFAULT_CERT_TIMEOUT,
                        help="seconds lego polls for the issued certificate (default 300)")
    args = parser.parse_args()
    validate_path_mapping(parser, args)
    if not valid_hostname(args.hostname) or args.keep_failed < 1 or args.keep_dry_run < 1:
        parser.error("invalid DNS hostname or failed-candidate retention")
    for name in ["candidate", "classic_cert", "classic_key", "ca", "output", "provider_config", "webroot"]:
        value = getattr(args, name)
        if value is not None:
            try:
                value = value.resolve()
                safe_config_value(value)
            except ValueError as exc:
                parser.error(str(exc))
            setattr(args, name, value)
    try:
        print(json.dumps(stage_and_verify(args), indent=2))
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Renewal not published: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
