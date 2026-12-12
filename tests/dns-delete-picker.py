import errno
import fcntl
import os
import pty
import select
import signal
import struct
import sys
import termios
import time
from pathlib import Path


def verify_picker(record_set, mode, command):
    rows, selected, excluded = {
        "txt": (
            (b"verification=a", b"verification=b", b"verification=c"),
            (0, 2),
            (b"child-value", b"192.0.2.1"),
        ),
        "address": (
            (b"192.0.2.1", b"192.0.2.2"),
            (1,),
            (b"verification=value", b"192.0.2.10", b"192.0.2.99"),
        ),
        "mail": (
            (b"priority=0 mx.example.net", b"priority=20 mx.example.net"),
            (1,),
            (b"other-mx.example.net", b"192.0.2.11"),
        ),
        "mixed": (
            (b"192.0.2.1", b"192.0.2.2", b"verification=value"),
            (0, 1, 2),
            (b"192.0.2.10", b"192.0.2.99"),
        ),
    }[record_set]
    child, terminal = pty.fork()
    if child == 0:
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        os.execv(command[0], command)

    output = bytearray()
    deadline = time.monotonic() + 12
    finished = False

    def read_until(marker=None):
        start = len(output)
        while True:
            remaining = max(0, deadline - time.monotonic())
            if not select.select([terminal], [], [], remaining)[0]:
                raise AssertionError(f"timed out waiting for {marker!r}")
            try:
                chunk = os.read(terminal, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                chunk = b""
            output.extend(chunk)
            if marker is not None and marker in output[start:]:
                return
            if not chunk:
                if marker is not None:
                    raise AssertionError(f"command exited before {marker!r}")
                return

    try:
        read_until(b"Enter review")
        assert b"Select DNS records to delete" in output
        assert all(row in output for row in rows)
        assert all(row not in output for row in excluded)
        if mode == "escape":
            os.write(terminal, b"\r")
            read_until(b"Select at least one DNS record.")
            assert b"[y/N]" not in output
            os.write(terminal, b"\x1b")
        else:
            keys = bytearray()
            cursor = 0
            for index in selected:
                keys.extend(b"\x1b[B" * (index - cursor))
                keys.extend(b" ")
                cursor = index
            os.write(terminal, keys + b"\r")
            noun = b"record" if len(selected) == 1 else b"records"
            read_until(b"Delete %d DNS %s? [y/N]" % (len(selected), noun))
            assert termios.tcgetattr(terminal)[3] & termios.ICANON, "terminal mode was not restored"
            preview = output.split(b"will be permanently deleted:")[-1]
            for index, row in enumerate(rows):
                assert (row in preview) == (index in selected), f"unexpected preview for {row!r}"
            assert b"METHOD=DELETE" not in Path(os.environ["MOCK_CURL_LOG"]).read_bytes()
            os.write(terminal, b"yes\n" if mode == "confirm" else b"n\n")
        read_until()
        _, status = os.waitpid(child, 0)
        finished = True
        expected_exit = 0 if mode == "confirm" else 1
        assert os.waitstatus_to_exitcode(status) == expected_exit, f"unexpected exit {status}"
        if mode != "confirm":
            assert b"Cancelled." in output
    except (OSError, AssertionError) as error:
        raise SystemExit(f"DNS picker {record_set} {mode}: {error}\nTerminal output: {bytes(output[-6000:])!r}") from error
    finally:
        os.close(terminal)
        if not finished:
            reaped, _ = os.waitpid(child, os.WNOHANG)
            if not reaped:
                try:
                    os.kill(child, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(child, 0)


verify_picker(sys.argv[1], sys.argv[2], sys.argv[3:])
