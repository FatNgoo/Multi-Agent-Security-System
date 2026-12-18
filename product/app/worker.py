"""Standalone queue worker: python -m app.worker."""
import signal
import threading

from app.common import configure_logging
from app.db.database import init_db
from app.services.investigations import JobWorker


def main():
    configure_logging()
    init_db()
    stopped = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stopped.set())
    worker = JobWorker()
    worker.start(force=True)
    try:
        while not stopped.wait(1):
            if not worker.thread.is_alive():
                raise RuntimeError("Queue worker stopped unexpectedly")
    finally:
        worker.stop()


if __name__ == "__main__":
    main()
