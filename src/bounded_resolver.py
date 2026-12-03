"""Process-wide bounded DNS workers shared by TCP and UDP consumers."""
from __future__ import annotations

from collections import deque
from contextlib import suppress
import select
import socket
import threading
import time

MAX_RESOLVER_WORKERS = 4
MAX_RESOLVER_REQUESTS = 64
RESOLUTION_TIMEOUT = 10.0


class _Resolution:
    def __init__(self, operation):
        self.operation = operation
        self.cancelled = False
        self.done = False
        self.result = None
        self.error = None


def client_disconnected(client, *, allow_half_close=False):
    if client is None:
        return False
    try:
        readable, _, _ = select.select([client], [], [], 0)
        if not readable:
            return False
        eof = not client.recv(1, socket.MSG_PEEK)
        # FIN only closes the peer's write side; completed proxy requests still
        # need their response. RST raises OSError and remains cancellable.
        return eof and not allow_half_close
    except (OSError, ValueError):
        return True


class _ResolverPool:
    """Cancel consumers, not OS DNS; never join workers or install atexit hooks."""
    def __init__(self):
        self.condition = threading.Condition()
        self.queue = deque()
        self.workers = []

    def submit(self, operation):
        with self.condition:
            if len(self.queue) >= MAX_RESOLVER_REQUESTS:
                return None
            job = _Resolution(operation)
            self.queue.append(job)
            if not self.workers:
                for index in range(MAX_RESOLVER_WORKERS):
                    worker = threading.Thread(target=self._run,
                                              name=f"netfusion-dns-{index}", daemon=True)
                    self.workers.append(worker)
                    worker.start()
            self.condition.notify()
            return job

    def cancel(self, job):
        with self.condition:
            job.cancelled = True
            job.operation = job.result = job.error = None
            with suppress(ValueError):
                self.queue.remove(job)
            self.condition.notify_all()

    def take_result(self, job):
        with self.condition:
            result = job.result
            job.result = None
            return job.done, result

    def wait(self, job, stop_event, client=None, timeout=RESOLUTION_TIMEOUT, *, allow_half_close=False):
        deadline = time.monotonic() + timeout
        try:
            while True:
                if stop_event.is_set() or client_disconnected(client, allow_half_close=allow_half_close):
                    raise OSError("Destination resolution cancelled: routing stopped or client disconnected.")
                if time.monotonic() >= deadline:
                    raise OSError("Destination resolution timed out.")
                with self.condition:
                    if job.cancelled:
                        raise OSError("Destination resolution cancelled.")
                    if job.done:
                        if job.error is not None:
                            raise job.error
                        result = job.result
                        job.result = None
                        return result
                    self.condition.wait(min(0.05, max(0, deadline - time.monotonic())))
        finally:
            self.cancel(job)

    def _run(self):
        while True:
            with self.condition:
                self.condition.wait_for(lambda: bool(self.queue))
                job = self.queue.popleft()
                operation = job.operation
                job.operation = None
            result = error = None
            try:
                result = operation()
            except Exception as exc:
                # Do not retain a traceback and its owner/client references.
                error = OSError(str(exc))
            finally:
                operation = None
            with self.condition:
                if not job.cancelled:
                    job.result, job.error, job.done = result, error, True
                self.condition.notify_all()
            job = result = error = None


resolver_pool = _ResolverPool()
