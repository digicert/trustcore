#!/usr/bin/env python3
"""Deterministically exercise transient PID reads against a LOCAL real nginx.

Forces two empty read snapshots (without altering nginx's write), then truncates
its pidfile after readiness to check cached-PID teardown. Never contacts a VM.
"""
import argparse
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "samples/nginx_mtc"))
from isolated_nginx import (NginxRunner, add_path_mapping_arguments, isolated_nginx, listener_absent,
                            validate_path_mapping, write_provider_config)


def require(condition, message):
    """Explicit check; bare assert is stripped by python -O and must not gate evidence."""
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    add_path_mapping_arguments(parser)
    parser.add_argument("--library-dir", required=True)
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    validate_path_mapping(parser, args)
    directory = Path(tempfile.mkdtemp(prefix="pidfile-race-", dir=args.runtime_dir)).resolve()
    runner = NginxRunner(container=args.container, library_dir=args.library_dir,
                         provider_config=write_provider_config(directory), host_root=args.host_root,
                         container_root=args.container_root)
    pidfile = directory / "nginx.pid"
    config = directory / "nginx.conf"
    real_read = Path.read_text
    forced_empty = 0
    pid = None
    port = None

    def transient_read(path, *params, **kwargs):
        nonlocal forced_empty
        if path == pidfile and forced_empty < 2:
            forced_empty += 1
            return ""
        return real_read(path, *params, **kwargs)

    try:
        with patch.object(Path, "read_text", new=transient_read):
            with isolated_nginx(directory, runner, args.hostname, [(args.certificate, args.key)]) as port:
                pid = int(real_read(pidfile, encoding="ascii"))
                require(forced_empty == 2, "expected two forced empty PID reads")
                pidfile.write_text("")
        require(port is not None and listener_absent(port), "isolated nginx listener survived cleanup")
        gone = subprocess.run(["podman", "exec", args.container, "test", "!", "-d", f"/proc/{pid}"],
                              capture_output=True, timeout=10)
        require(gone.returncode == 0, "nginx process survived cached-PID teardown")
        result = {"pass": True, "forced_empty_reads": forced_empty,
                  "truncated_after_readiness": True, "native_process_gone": True,
                  "listener_absent": True, "runtime": str(directory)}
        args.output.write_text(json.dumps(result, indent=2) + "\n")
        print("PASS real nginx: two empty PID reads retried; truncated-file teardown stopped server")
        return 0
    finally:
        # Test failure must not itself leave an orphan. Signal only a PID whose
        # command line still names this exact private configuration.
        if pid is None and pidfile.exists():
            pid = runner.owned_pid(directory, config)
        if pid is not None:
            exists = subprocess.run(["podman", "exec", args.container, "test", "-d", f"/proc/{pid}"],
                                    capture_output=True, timeout=10)
            if exists.returncode == 0:
                owned = runner.owned_pid(directory, config, pid=pid)
                if owned is not None:
                    runner.signal(owned, signal.SIGTERM, directory)


if __name__ == "__main__":
    raise SystemExit(main())
