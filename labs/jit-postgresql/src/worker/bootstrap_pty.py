"""Relay the documented Session Manager command through a local terminal."""
import argparse
import errno
import os
import pty
import select
import signal
import sys
import time


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--target', required=True)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--region', required=True)
    args = parser.parse_args()
    child, terminal = pty.fork()
    if child == 0:
        os.execvp('aws', ['aws', 'ssm', 'start-session', '--target', args.target,
                          '--profile', args.profile, '--region', args.region])

    def terminate(_signal, _frame):
        raise SystemExit(143)

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    completed = False
    # The caller supplies one fixed, single-line helper command via stdin.
    # Give the interactive shell time to receive input after the plugin starts.
    sources = [terminal, sys.stdin.fileno()]
    command = bytearray()
    send_at = None
    try:
        while True:
            delay = max(0, send_at - time.monotonic()) if send_at is not None else None
            ready, _, _ = select.select(sources, [], [], delay)
            if terminal in ready:
                try:
                    data = os.read(terminal, 8192)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not data:
                    break
                write_all(sys.stdout.fileno(), data)
            if sys.stdin.fileno() in ready:
                data = os.read(sys.stdin.fileno(), 8192)
                if not data:
                    sources.remove(sys.stdin.fileno())
                else:
                    command.extend(data)
                    if len(command) > 8192:
                        return 2
                    if command.endswith(b'\n'):
                        sources.remove(sys.stdin.fileno())
                        send_at = time.monotonic() + 2
            if send_at is not None and time.monotonic() >= send_at:
                write_all(terminal, command[:-1] + b'\r')
                command.clear()
                send_at = None
        completed = True
    finally:
        os.close(terminal)
        if not completed:
            try:
                os.killpg(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
        _, status = os.waitpid(child, 0)
    return os.waitstatus_to_exitcode(status)


if __name__ == '__main__':
    sys.exit(main())
