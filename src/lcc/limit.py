"""Programs with a limit.

`run`: a time that holds for what it started itself, too. The ssh of git or of
Ansible would otherwise keep the output open, and with it us.

`answer`: what a device says over SSH, up to a size. One that somebody has taken
over must not fill the controller's memory by never coming to an end."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from typing import IO

MOST = 2 ** 25                             # a whole list of logins is some MB


def run(cmd: list[str], seconds: float, env: dict[str, str] | None = None) -> tuple[int | None, str]:
    """How it ended and what it said; None if it took too long."""
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                         env=env, start_new_session=True)
    try:
        said, _ = p.communicate(timeout=seconds)
        return p.returncode, said
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        return None, p.communicate(timeout=10)[0] or ""


def answer(argv: list[str], seconds: float, given: bytes | None = None, together: bool = False) -> subprocess.CompletedProcess[bytes]:
    """`together`: errors in between the output. Raises TimeoutExpired. Whoever
    says too much is cut off, which looks like a connection that broke."""
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL if given is None else subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT if together else subprocess.PIPE)
    said: dict[str, list[bytes]] = {"out": [], "err": []}
    over = threading.Event()

    def read(pipe: IO[bytes], to: str) -> None:
        had = 0
        with pipe:
            while part := pipe.read1(65536):       # type: ignore[attr-defined]
                had += len(part)
                if had > MOST:
                    over.set()
                    p.kill()
                    return
                said[to].append(part)

    def write() -> None:
        try:
            with p.stdin as pipe:                  # type: ignore[union-attr]
                pipe.write(given or b"")
        except OSError:                            # it did not want to hear all of it
            pass
    todo = [threading.Thread(target=read, args=(p.stdout, "out"), daemon=True)]
    if not together:
        todo.append(threading.Thread(target=read, args=(p.stderr, "err"), daemon=True))
    if given is not None:
        todo.append(threading.Thread(target=write, daemon=True))
    end = time.monotonic() + seconds
    for t in todo:
        t.start()
    try:
        for t in todo:
            t.join(max(0, end - time.monotonic()))
            if t.is_alive():
                raise subprocess.TimeoutExpired(argv, seconds)
        p.wait(max(0.1, end - time.monotonic()))
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    if over.is_set():
        why = b"it says far more than it should, and was cut off"
        return subprocess.CompletedProcess(argv, 255, why if together else b"", why)
    return subprocess.CompletedProcess(argv, p.returncode, b"".join(said["out"]), b"".join(said["err"]))
