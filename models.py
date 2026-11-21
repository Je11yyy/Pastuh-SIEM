from queue import Queue
from config import QUEUE_SIZE


class _Stop:
    """Sentinel that tells the Worker to drain the queue and exit."""

    def __repr__(self):
        return "STOP"

STOP = _Stop()
queue_logs = Queue(maxsize=QUEUE_SIZE)
