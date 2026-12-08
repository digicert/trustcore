"""Shared local-only nginx harness and public-certificate/diagnostic utilities."""
import base64
import contextlib
import hashlib
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import time
from dataclasses import dataclass


def cert_der_from_pem(text):
    return base64.b64decode(text.split("-----BEGIN CERTIFICATE-----")[1]
                           .split("-----END CERTIFICATE-----")[0], validate=False)


def cert_der(path):
    return cert_der_from_pem(Path(path).read_text())


def fingerprint_pem(text):
    return hashlib.sha256(cert_der_from_pem(text)).hexdigest()


def fingerprint(path):
    return fingerprint_pem(Path(path).read_text())


def require_mtc_certificate(openssl, certificate, log_dir=None):
    text = command([str(openssl), "x509", "-in", str(certificate), "-noout", "-text"],
                   log_dir=log_dir).decode()
    algorithm = re.search(r"(?m)^[ \t]*Signature Algorithm: ([^\r\n]+)$", text)
    if not algorithm or algorithm.group(1).strip() != "MTC Proof":
        raise ValueError("certificate does not have a recognized MTC proof")


def valid_hostname(name):
    return (0 < len(name) <= 253 and all(
        0 < len(label) <= 63 and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label, re.I)
        for label in name.split(".")))


def safe_config_value(value):
    if any(c in str(value) for c in '\n\r";{}\\$'):
        raise ValueError("unsafe nginx configuration value")
    return str(value)


def redact(text):
    if isinstance(text, bytes):
        text = text.decode(errors="replace")
    text = re.sub(r"(?ms)^SSL-Session:\n.*?^---\n", "[TLS session details omitted]\n", text)
    text = re.sub(r"(?s)-----BEGIN [^-]+-----.*?-----END [^-]+-----", "[PEM omitted]", text)
    text = re.sub(r"(?im)(authorization|password|secret|token|api[-_]key|psk|master[-_]key)(\s*[:=]\s*)[^\r\n]+",
                  r"\1\2[redacted]", text)
    def opaque(match):
        token = match.group()
        prefix = text[text.rfind("\n", 0, match.start()) + 1:match.start()]
        # Known secret fields were removed first. Preserve useful filesystem
        # paths and explicitly labelled public hex digests, not arbitrary hex
        # strings that could be unlabeled secret material.
        if token.startswith(("/", "./", "../")) and token.count("/") >= 2 and "=" not in token:
            return token
        if re.fullmatch(r"[0-9a-fA-F]{40,128}", token) and re.search(
                r"(?:sha(?:1|224|256|384|512)|fingerprint|digest)\s*[:=]\s*$", prefix, re.I):
            return token
        return "[opaque value omitted]"
    return re.sub(r"[A-Za-z0-9+/_-]{32,}={0,2}", opaque, text)


def log_diagnostic(directory, text):
    """Private, redacted stderr only; never log argv or unfiltered issuer output."""
    if directory is None:
        return
    path = Path(directory) / "diagnostics.log"
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as out:
        out.write(redact(text) + "\n")


def command(argv, timeout=60, log_dir=None, **kwargs):
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired as exc:
        log_diagnostic(log_dir, exc.stderr or b"command timed out")
        # TimeoutExpired.__str__ contains the entire argv (possibly credentials).
        raise RuntimeError(f"{Path(argv[0]).name} timed out; see private diagnostics.log") from None
    if p.returncode:
        log_diagnostic(log_dir, p.stderr)
        raise RuntimeError(f"{Path(argv[0]).name} failed (exit {p.returncode}); see private diagnostics.log")
    return p.stdout


def write_provider_config(directory):
    path = Path(directory) / "openssl.cnf"
    path.write_bytes(Path(__file__).with_name("openssl.cnf").read_bytes())
    return path


def add_path_mapping_arguments(parser):
    parser.add_argument("--host-root", type=Path, help="absolute host mount root")
    parser.add_argument("--container-root", type=Path, help="absolute path of the same mount in the container")


def validate_path_mapping(parser, args):
    if args.container is None:
        args.host_root = None
        args.container_root = None
    try:
        NginxRunner(container=args.container, host_root=args.host_root, container_root=args.container_root)
    except ValueError as exc:
        parser.error(str(exc))


@dataclass
class NginxRunner:
    executable: str = "/usr/sbin/nginx"
    container: str = None
    library_dir: str = ""
    provider_config: Path = None
    host_root: Path = None
    container_root: Path = None

    def __post_init__(self):
        # Mapping is paired: omit both for the existing same-path behavior.
        if (self.host_root is None) != (self.container_root is None):
            raise ValueError("host and container roots must be specified together")
        if self.host_root is not None:
            if not self.container:
                raise ValueError("path mapping requires a container")
            if not Path(self.host_root).is_absolute() or not Path(self.container_root).is_absolute():
                raise ValueError("host and container roots must be absolute paths")
            self.host_root = Path(self.host_root).resolve()
            self.container_root = Path(self.container_root)

    def container_path(self, path):
        # With no mapping, preserve the original host/container path behavior.
        if not self.container or self.host_root is None:
            return str(path)
        resolved = Path(path).resolve()
        try:
            relative = resolved.relative_to(self.host_root)
        except ValueError:
            return str(resolved)
        return str(self.container_root / relative)

    def environment(self):
        env = os.environ.copy()
        env.update(LD_LIBRARY_PATH=self.library_dir, OPENSSL_CONF=str(self.provider_config))
        return env

    def argv(self):
        prefix = (["podman", "exec", self.container, "env",
                   "LD_LIBRARY_PATH=" + self.container_path(self.library_dir),
                   "OPENSSL_CONF=" + self.container_path(self.provider_config)] if self.container else [])
        return prefix + [self.executable]

    def owned_pid(self, directory, config, pid=None):
        if pid is None:
            pidfile = directory / "nginx.pid"
            try:
                raw = pidfile.read_text(encoding="ascii")
            except (FileNotFoundError, UnicodeDecodeError):
                return None
            # nginx creates/truncates the file before writing "%P%N". Only a
            # complete newline-terminated decimal record is authoritative;
            # empty/partial/malformed contents mean "not ready", never a PID.
            if not re.fullmatch(r"[0-9]{1,10}\n", raw):
                return None
            pid = int(raw)
            if pid <= 1 or pid > 2147483647:
                return None
        if not isinstance(pid, int) or pid <= 1 or pid > 2147483647:
            raise RuntimeError("invalid isolated nginx PID")
        if self.container:
            cmdline = command(["podman", "exec", self.container, "cat", f"/proc/{pid}/cmdline"],
                              log_dir=directory)
        else:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        if self.container_path(config).encode() not in cmdline.split(b"\0"):
            raise RuntimeError("refusing to signal/accept readiness from an unrelated process")
        return pid

    def signal(self, pid, signum, directory):
        if self.container:
            command(["podman", "exec", self.container, "kill", f"-{signum}", str(pid)], log_dir=directory)
        else:
            os.kill(pid, signum)

    def verify_libraries(self, pid, directory):
        # Inspect the running process so system OpenSSL cannot pass silently.
        if self.container:
            maps = command(["podman", "exec", self.container, "cat", f"/proc/{pid}/maps"],
                           log_dir=directory).decode()
        else:
            maps = Path(f"/proc/{pid}/maps").read_text()
        loaded = set()
        # Record the mapped inode and filename for exact connector-library matching.
        for line in maps.splitlines():
            fields = line.split(None, 5)
            if len(fields) == 6 and fields[4].isdigit():
                loaded.add((int(fields[4]), Path(fields[5].strip()).name))
        for name in ("libopenssl_shim.so", "libnanossl.so", "libnanocrypto.so"):
            try:
                library = (Path(self.library_dir) / name).resolve(strict=True)
                identity = (library.stat().st_ino, library.name)
            except OSError as exc:
                raise RuntimeError(f"cannot verify connector library {name}") from exc
            if identity not in loaded:
                raise RuntimeError(f"isolated nginx did not load connector library {name}")

        crypto_name = "libcrypto.so.3"
        try:
            crypto = (Path(self.library_dir) / crypto_name).resolve(strict=True)
            crypto_identity = (crypto.stat().st_ino, crypto.name)
        except OSError as exc:
            raise RuntimeError(f"cannot verify connector library {crypto_name}") from exc
        if crypto_identity not in loaded:
            raise RuntimeError(f"isolated nginx did not load connector library {crypto_name}")


def stop_process(process, runner, directory, config, timeout=5, pid=None):
    """Signal only a verified server PID; always reap our child/exec wrapper."""
    if process.poll() is not None:
        process.wait(timeout=timeout)
        return
    sent_term = False
    try:
        pid = runner.owned_pid(directory, config, pid=pid)
        if pid is not None:
            runner.signal(pid, signal.SIGTERM, directory)
            sent_term = True
    finally:
        # Even the FIRST lookup can fail (I/O/ownership/transport). Cleanup of
        # our direct child must not depend on successfully parsing a pidfile.
        try:
            if not sent_term:
                process.terminate()
        finally:
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    # A cached ready PID remains useful after pidfile removal
                    # or truncation, but ownership is rechecked before a signal.
                    pid = runner.owned_pid(directory, config, pid=pid)
                    if pid is not None:
                        runner.signal(pid, signal.SIGKILL, directory)
                finally:
                    process.kill()
                    process.wait(timeout=timeout)


def listener_absent(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=.2):
            return False
    except (ConnectionRefusedError, ConnectionResetError, TimeoutError):
        return True


def wait_ready(process, runner, directory, config, port, attempts=100):
    for _ in range(attempts):
        if process.poll() is not None:
            raise RuntimeError("isolated nginx exited before readiness")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.1):
                # Bind-close-start has an unavoidable port-allocation race. A
                # successful connect alone is not evidence OUR nginx is ready.
                pid = runner.owned_pid(directory, config)
                if pid is not None and process.poll() is None:
                    return pid
        except (ConnectionRefusedError, ConnectionResetError, TimeoutError):
            pass
        time.sleep(.05)
    raise RuntimeError("isolated nginx did not become ready")


@contextlib.contextmanager
def isolated_nginx(directory, runner, hostname, certificates, *, body="mc128-local",
                   directives="", tickets=False, shutdown_timeout=5, port=None):
    """One config/readiness/ownership/teardown implementation for tests and renewal.

    certificates contains public-cert/private-key PATH pairs. No key is copied.
    directories must be private and accessible inside the container.
    directives is developer-owned nginx config, not external/user content.
    """
    directory = Path(directory).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    if not valid_hostname(hostname):
        raise ValueError("hostname must have valid DNS labels (63 chars, 253 total)")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    for value in [directory, hostname, runner.library_dir, runner.provider_config, body]:
        safe_config_value(value)
    certs = "\n".join(f'ssl_certificate "{safe_config_value(runner.container_path(cert))}";\n'
                       f'ssl_certificate_key "{safe_config_value(runner.container_path(key))}";' for cert, key in certificates)
    try:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port if port is not None else 0))
            port = sock.getsockname()[1]
    except OSError as exc:
        raise RuntimeError(f"Cannot bind 127.0.0.1:{port}: {exc.strerror}") from exc
    config = directory / "nginx.conf"
    nginx_directory = safe_config_value(runner.container_path(directory))
    config.write_text(f'''pid {nginx_directory}/nginx.pid;
error_log {nginx_directory}/error.log info;
events {{ worker_connections 64; }}
http {{
 access_log off;
 client_body_temp_path {nginx_directory}/body;
 proxy_temp_path {nginx_directory}/proxy;
 fastcgi_temp_path {nginx_directory}/fastcgi;
 uwsgi_temp_path {nginx_directory}/uwsgi;
 scgi_temp_path {nginx_directory}/scgi;
 server {{
  listen 127.0.0.1:{port} ssl;
  server_name {hostname};
  ssl_protocols TLSv1.3;
  ssl_session_cache off;
  ssl_session_tickets {"on" if tickets else "off"};
  {certs}
  {directives}
  location / {{ return 200 "{body}\\n"; }}
 }}
}}
''')
    argv = runner.argv() + ["-p", nginx_directory, "-c", runner.container_path(config)]
    command(argv + ["-t", "-e", "stderr"], env=runner.environment(), log_dir=directory)
    with (directory / "process.log").open("w") as log:
        process = subprocess.Popen(argv + ["-g", "daemon off; master_process off;"],
                                   env=runner.environment(), stdout=log, stderr=log)
    pid = None
    try:
        pid = wait_ready(process, runner, directory, config, port)
        runner.verify_libraries(pid, directory)
        yield port
    finally:
        stop_process(process, runner, directory, config, timeout=shutdown_timeout, pid=pid)
        if pid is not None and not listener_absent(port):
            raise RuntimeError("isolated nginx listener survived cleanup")
