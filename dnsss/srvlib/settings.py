from __future__ import annotations

from os import getenv

# Reference: https://www.netmeister.org/blog/dns-size.html
UDP_MAXLEN = max(0x01F7, int(getenv('UDP_MAXLEN', 0x1000)))
UDP_NOBUFS_COOLOFF = max(0.005, float(getenv('UDP_NOBUFS_COOLOFF', 0.01)))
TCP_MAXLEN = max(0x1000, int(getenv('TCP_MAXLEN', 0xFFFF)))
TCP_MAXCONN = max(1, int(getenv('TCP_MAXCONN', 0x100)))
"Absolute TCP connection limit, constrains TCP_MAXCONN_PER_WORKER."
TCP_MAXCONN_PER_WORKER = max(1, int(getenv('TCP_MAXCONN_PER_WORKER', 8)))
"TCP connection limit as a multiple of the number of workers, constrained by TCP_MAXCONN."
TCP_NOFILES_COOLOFF = max(0.005, float(getenv('TCP_NOFILES_COOLOFF', 0.01)))
TCP_LISTEN_BACKLOG = max(1, int(getenv('TCP_LISTEN_BACKLOG', 0x80)))
TCP_READ_TIMEOUT = max(0.01, float(getenv('TCP_READ_TIMEOUT', 3.0)))
TCP_WRITE_TIMEOUT = max(0.01, float(getenv('TCP_WRITE_TIMEOUT', 3.0)))
TCP_ACQUIRE_TIMEOUT = max(0.01, float(getenv('TCP_ACQUIRE_TIMEOUT', 0.1)))
TCP_ACCEPT_TIMEOUT = max(0.01, float(getenv('TCP_ACCEPT_TIMEOUT', 0.5)))
WIRE_TRANSACTION_TTL = max(0.05, float(getenv('WIRE_TRANSACTION_TTL', 10.0)))

__all__ = [k for k in locals() if k.upper() == k and not k.startswith('_')]