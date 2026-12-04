#!/usr/bin/env python3
"""MC-173: real LOCAL nginx, separate CTXs/listeners in one process.

Mixed-port policies test CTX independence, not a promise that SNI changes the
protocol already selected with the default context (nginx/OpenSSL semantics).
"""
import argparse
import hashlib
import json
from pathlib import Path
from dataclasses import replace
import socket
import ssl
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "samples/nginx_mtc"))
from isolated_nginx import NginxRunner, NginxVhost, fingerprint, isolated_nginx_group, write_provider_config


def probe(port, hostname, cert, version, body):
    context = ssl.create_default_context(cafile=str(cert))
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    if version:
        context.minimum_version = context.maximum_version = version
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as plain:
            with context.wrap_socket(plain, server_hostname=hostname) as connection:
                selected = connection.version()
                peer = hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest()
                connection.sendall((f"GET / HTTP/1.0\r\nHost: {hostname}\r\n\r\n").encode())
                response = b""
                while True:
                    part = connection.recv(65536)
                    if not part:
                        break
                    response += part
                if b" 200 " not in response.split(b"\r\n", 1)[0] or body.encode() not in response:
                    raise RuntimeError("wrong vhost HTTP response")
                if peer != fingerprint(cert):
                    raise RuntimeError("unexpected authenticated classic leaf")
                return {"accepted": True, "version": selected, "peer_sha256": peer}
    except ssl.SSLCertVerificationError:
        raise  # A trust/time/name failure must never count as protocol rejection.
    except (ssl.SSLError, ConnectionResetError) as exc:
        return {"accepted": False, "error": type(exc).__name__, "reason": str(exc)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    parser.add_argument("--library-dir", required=True)
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    runtime = Path(tempfile.mkdtemp(prefix="mc173-", dir=args.runtime_dir)).resolve()
    runner = NginxRunner(container=args.container, library_dir=args.library_dir,
                          provider_config=write_provider_config(runtime))
    policies = [("13only", "TLSv1.3", "", {"TLSv1.3"}),
                ("12only", "TLSv1.2", "", {"TLSv1.2"}),
                ("mixed", "TLSv1.2 TLSv1.3", "", {"TLSv1.2", "TLSv1.3"})]
    bounds = [("minimum13", "TLSv1.2 TLSv1.3", "ssl_conf_command MinProtocol TLSv1.3;", {"TLSv1.3"}),
              ("maximum12", "TLSv1.2 TLSv1.3", "ssl_conf_command MaxProtocol TLSv1.2;", {"TLSv1.2"}),
              ("options-intersection", "TLSv1.3", "ssl_conf_command MinProtocol TLSv1.2;", {"TLSv1.3"})]
    empty = [("empty-range", "TLSv1.2 TLSv1.3", "ssl_conf_command MinProtocol TLSv1.3; ssl_conf_command MaxProtocol TLSv1.2;", set()),
             ("empty-options", "TLSv1.3", "ssl_conf_command MaxProtocol TLSv1.2;", set()),
             ("control", "TLSv1.2 TLSv1.3", "", {"TLSv1.2", "TLSv1.3"})]
    env_max = [("13-not-broadened", "TLSv1.3", "", set()),
               ("mixed-limited12", "TLSv1.2 TLSv1.3", "", {"TLSv1.2"}),
               ("bound-not-broadened", "TLSv1.2 TLSv1.3", "ssl_conf_command MinProtocol TLSv1.3;", set())]
    env_min = [("12-not-broadened", "TLSv1.2", "", set()),
               ("mixed-limited13", "TLSv1.2 TLSv1.3", "", {"TLSv1.3"}),
               ("bound-not-broadened", "TLSv1.2 TLSv1.3", "ssl_conf_command MaxProtocol TLSv1.2;", set())]
    groups = [("forward", policies, {}), ("reverse", list(reversed(policies)), {}),
              ("bounds", bounds, {}), ("empty", empty, {}),
              ("env-max", env_max, {"OPENSSL_MAX_TLS_VERSION": "TLS1_2_VERSION"}),
              ("env-min", env_min, {"OPENSSL_MIN_TLS_VERSION": "TLS1_3_VERSION"})]
    rows = []
    for group, specs, environment in groups:
        vhosts = [NginxVhost(args.hostname, [(args.certificate, args.key)], protocols, name, directives)
                  for name, protocols, directives, _ in specs]
        child_runner = replace(runner, environment_overrides=environment)
        with isolated_nginx_group(runtime / group, child_runner, vhosts) as ports:
            # Interleave requests to different CTXs to detect connection-time
            # global reset/leakage as well as configuration-order leakage.
            for forced, label in [(ssl.TLSVersion.TLSv1_2, "TLSv1.2"),
                                  (ssl.TLSVersion.TLSv1_3, "TLSv1.3"), (None, "auto")]:
                for port, (name, _, _, allowed) in zip(ports, specs):
                    result = probe(port, args.hostname, args.certificate, forced, name)
                    expected = label in allowed if forced else bool(allowed)
                    ok = result["accepted"] == expected
                    if expected and result["accepted"]:
                        ok &= result["version"] == (label if forced else max(allowed))
                    row = dict(group=group, vhost=name, offer=label, expected_accept=expected,
                               **result, **{"pass": bool(ok)})
                    rows.append(row)
                    print(("PASS " if ok else "FAIL ") + f"{group}/{name}/{label}", flush=True)
    result = {"runtime": str(runtime), "checks": rows, "pass": all(x["pass"] for x in rows)}
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
