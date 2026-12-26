"""Reaching a source database: secrets come from the macOS Keychain, never from files."""
import contextlib
import socket
import subprocess
import time

from .config import FixbenchError


def secret(service: str, account: str) -> str:
    r = subprocess.run(["security", "find-generic-password", "-s", service, "-a", account, "-w"],
                       capture_output=True, text=True)
    if r.returncode:
        raise FixbenchError(f"No Keychain entry for service {service!r}, account {account!r}")
    return r.stdout.rstrip("\n")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def open_route(access: dict):
    """Yield a loopback port that leads to the source database."""
    if access["type"] != "cloudflared":
        raise FixbenchError(f"Access type {access['type']!r} is not supported yet")
    port = free_port()
    proc = subprocess.Popen(
        ["cloudflared", "access", "tcp", "--hostname", access["hostname"], "--url", f"127.0.0.1:{port}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise FixbenchError("cloudflared exited before the tunnel opened")
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        else:
            raise FixbenchError("The tunnel did not open within 10 seconds")
        yield port
    finally:
        proc.terminate()
        proc.wait(timeout=10)
