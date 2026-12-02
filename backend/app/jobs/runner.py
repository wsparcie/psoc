"""Running external tools with argument lists (never a shell string)."""

import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable, Protocol


class CommandTimeout(RuntimeError):
    pass


@dataclass
class CompletedProcess:
    returncode: int
    stdout: str
    stderr: str


OnLine = Callable[[str, str], None]
ShouldCancel = Callable[[], bool]


class Runner(Protocol):
    def run(
        self,
        argv: list[str],
        *,
        timeout: float,
        on_line: OnLine,
        should_cancel: ShouldCancel,
        stdin: str | None = None,
    ) -> CompletedProcess: ...


class SubprocessRunner:
    """Stream a subprocess's output, enforcing a timeout and cancellation.

    ``argv`` is always a list and ``shell=False`` so no shell metacharacters
    are ever interpreted.
    """

    def run(
        self,
        argv: list[str],
        *,
        timeout: float,
        on_line: OnLine,
        should_cancel: ShouldCancel,
        stdin: str | None = None,
    ) -> CompletedProcess:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            shell=False,
        )
        if stdin is not None and process.stdin is not None:
            process.stdin.write(stdin)
            process.stdin.close()
        stdout: list[str] = []
        stderr: list[str] = []

        def pump(stream, name: str, sink: list[str]) -> None:
            if stream is None:
                return
            for line in stream:
                line = line.rstrip("\n")
                sink.append(line)
                try:
                    on_line(name, line)
                except Exception:
                    pass

        readers = [
            threading.Thread(target=pump, args=(process.stdout, "stdout", stdout), daemon=True),
            threading.Thread(target=pump, args=(process.stderr, "stderr", stderr), daemon=True),
        ]
        for reader in readers:
            reader.start()

        deadline = time.monotonic() + timeout
        timed_out = False
        try:
            while process.poll() is None:
                if should_cancel():
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    process.kill()
                    break
                time.sleep(0.05)
        finally:
            for reader in readers:
                reader.join(timeout=5)

        if timed_out:
            raise CommandTimeout(f"timed out after {timeout}s")

        return CompletedProcess(
            returncode=process.returncode if process.returncode is not None else -1,
            stdout="\n".join(stdout),
            stderr="\n".join(stderr),
        )
