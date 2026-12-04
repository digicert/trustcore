#!/usr/bin/env python3
"""Hermetic shim-client vs independent system-TLS server, TCP loopback only."""
import argparse
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "samples/nginx_mtc"))
from isolated_nginx import write_provider_config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    parser.add_argument("--library-dir", required=True)
    parser.add_argument("--probe", default="/work/ctest-nginx/protocol_client_probe")
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    directory = Path(tempfile.mkdtemp(prefix="mc173-client-", dir=args.runtime_dir))
    provider = write_provider_config(directory)
    rows = []
    for version, label in [(ssl.TLSVersion.TLSv1_2, "TLSv1.2"), (ssl.TLSVersion.TLSv1_3, "TLSv1.3")]:
        for profile, allowed in [("13-only", {"TLSv1.3"}), ("12-only", {"TLSv1.2"}),
                                 ("mixed", {"TLSv1.2", "TLSv1.3"}),
                                 ("ssl13-only", {"TLSv1.3"}), ("ssl12-only", {"TLSv1.2"})]:
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0)); listener.listen(1); listener.settimeout(12)
            port = listener.getsockname()[1]
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = context.maximum_version = version
            context.load_cert_chain(args.certificate, args.key)
            server = []
            def serve():
                try:
                    plain, _ = listener.accept()
                    with plain:
                        plain.settimeout(12)
                        with context.wrap_socket(plain, server_side=True) as secure:
                            server.append(secure.version())
                except (ssl.SSLError, OSError) as exc:
                    server.append(type(exc).__name__)
                finally:
                    listener.close()
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            cmd = ["podman", "exec", args.container, "env", "LD_LIBRARY_PATH=" + args.library_dir,
                   "OPENSSL_CONF=" + str(provider), args.probe, str(port), profile, args.hostname]
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            finally:
                listener.close(); thread.join(timeout=15)
            if thread.is_alive():
                raise RuntimeError("protocol server thread did not stop")
            expected = label in allowed
            ok = (p.returncode == 0 and "PROTOCOL=" + label in p.stdout and label in server) if expected else (
                p.returncode == 1 and label not in server)
            row = {"server": label, "client": profile, "expected_accept": expected,
                   "exit": p.returncode, "client_output": p.stdout.strip(),
                   "diagnostic": p.stderr[-1200:], "server_observed": server, "pass": ok}
            rows.append(row)
            print(("PASS " if ok else "FAIL ") + f"client {profile} -> server {label}", flush=True)
    args.output.write_text(json.dumps({"checks": rows, "pass": all(x["pass"] for x in rows)}, indent=2) + "\n")
    return 0 if all(x["pass"] for x in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
