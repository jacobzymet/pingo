"""Private desktop subprocess. Only structured CLI arguments arrive on stdin."""

import json
import sys
import threading

from .cli import main
from .worker_io import read_request


def run():
    stop = threading.Event()
    lock = threading.Lock()

    def emit(kind, **fields):
        with lock:
            print(json.dumps({"event": kind, **fields}), flush=True)

    try:
        argv = read_request(sys.stdin)

        def watch_parent():
            # Stop is the only follow-up command. EOF, malformed input, and
            # a broken pipe all signal that the parent can no longer supervise.
            try:
                sys.stdin.readline(16)
            finally:
                stop.set()

        threading.Thread(target=watch_parent, daemon=True).start()
        code = main(argv, events=emit, stop=stop)
    except (KeyError, TypeError, ValueError, OSError) as exc:
        emit("error", text=str(exc))
        code = 1
    emit("finished", code=code)
    return code


if __name__ == "__main__":
    raise SystemExit(run())
