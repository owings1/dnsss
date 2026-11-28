from __future__ import annotations

import enum
import errno
import logging
import queue
from typing import Callable, Final, TYPE_CHECKING

lazy from . import settings

if TYPE_CHECKING:
  from typing import overload
  from .types import WireAddr

__all__ = []

class ClientConnectionError(Exception):
  pass

class PrematureEOFError(ClientConnectionError):
  pass

class PayloadTooLarge(ValueError):
  pass

class MultipartUnsupported(Exception):
  pass

class StreamUnlimitedUnsupported(Exception):
  pass

class StreamConsumed(RuntimeError):
  pass

__all__ += [
  'ClientConnectionError',
  'PrematureEOFError',
  'PayloadTooLarge',
  'MultipartUnsupported',
  'StreamConsumed',
  'StreamUnlimitedUnsupported',
]

class ECode(enum.IntEnum):
  E_BLOCKED             = 0x04
  E_BROKEN_PIPE         = 0x05
  E_BUFFER_FULL         = 0x06
  E_CLIENT_UNREACHABLE  = 0x07
  E_CONN_RESET          = 0x08
  E_INTERRUPTED         = 0x09
  E_NO_FILES            = 0x0A
  E_PAYLOAD_TOO_LARGE   = 0x0B
  E_PREMATURE_EOF       = 0x0C
  E_QUEUE_FULL          = 0x0D
  E_SHUTDOWN            = 0x0E
  E_SOCKET_CLOSED       = 0x0F
  E_TIMEOUT             = 0x10
  E_UNKNOWN             = 0x11
  E_UNREACHABLE         = 0x12
  E_NO_MULTI_SUPPORT    = 0x13
  E_QUEUE_SHUTDOWN      = 0x14
  E_NO_STREAM_UNLIMITED = 0x15
  E_STREAM_CONSUMED     = 0x16

E_BLOCKED: Final = ECode.E_BLOCKED
E_BROKEN_PIPE: Final = ECode.E_BROKEN_PIPE
E_BUFFER_FULL: Final = ECode.E_BUFFER_FULL
E_CLIENT_UNREACHABLE: Final = ECode.E_CLIENT_UNREACHABLE
E_CONN_RESET: Final = ECode.E_CONN_RESET
E_INTERRUPTED: Final = ECode.E_INTERRUPTED
E_NO_FILES: Final = ECode.E_NO_FILES
E_PAYLOAD_TOO_LARGE: Final = ECode.E_PAYLOAD_TOO_LARGE
E_PREMATURE_EOF: Final = ECode.E_PREMATURE_EOF
E_QUEUE_FULL: Final = ECode.E_QUEUE_FULL
E_SHUTDOWN: Final = ECode.E_SHUTDOWN
E_SOCKET_CLOSED: Final = ECode.E_SOCKET_CLOSED
E_TIMEOUT: Final = ECode.E_TIMEOUT
E_UNKNOWN: Final = ECode.E_UNKNOWN
E_UNREACHABLE: Final = ECode.E_UNREACHABLE
E_NO_MULTI_SUPPORT: Final = ECode.E_NO_MULTI_SUPPORT
E_QUEUE_SHUTDOWN: Final = ECode.E_QUEUE_SHUTDOWN
E_NO_STREAM_UNLIMITED: Final = ECode.E_NO_STREAM_UNLIMITED
E_STREAM_CONSUMED: Final = ECode.E_STREAM_CONSUMED

__all__ += ['ECode'] + [e.name for e in ECode]

class EFlag(enum.IntFlag):
  ANY = 0
  UDP = 1
  TCP = 2
  LIS = 4
  REQ = 8
  REP = 16
  BRD = 32

ANY: Final = EFlag.ANY
UDP: Final = EFlag.UDP
TCP: Final = EFlag.TCP
LIS: Final = EFlag.LIS
REQ: Final = EFlag.REQ
REP: Final = EFlag.REP
BRD: Final = EFlag.BRD

__all__ += ['EFlag', 'ANY'] + [f.name for f in EFlag]

EXCTYPE_ECODES = {
  queue.Full                 : E_QUEUE_FULL,
  queue.ShutDown             : E_QUEUE_SHUTDOWN,
  PayloadTooLarge            : E_PAYLOAD_TOO_LARGE,
  TimeoutError               : E_TIMEOUT,
  MultipartUnsupported       : E_NO_MULTI_SUPPORT,
  PrematureEOFError          : E_PREMATURE_EOF,
  StreamUnlimitedUnsupported : E_NO_STREAM_UNLIMITED,
  StreamConsumed             : E_STREAM_CONSUMED,
}

ERRNO_ECODES: list[None|tuple[tuple[EFlag, ECode], ...]] = [None] * (max(errno.errorcode) + 1)

for _k, _v in {
  errno.EPERM: {
    TCP|REP: E_BLOCKED,
    UDP|REP: E_BLOCKED,
    UDP|BRD: E_BLOCKED,
  },
  errno.EACCES: {
    TCP|REP: E_BLOCKED,
    UDP|REP: E_BLOCKED,
    UDP|BRD: E_BLOCKED,
  },
  errno.EPIPE: {
    TCP|REP: E_BROKEN_PIPE,
    TCP|REQ: E_CONN_RESET,
  },
  errno.ESHUTDOWN: {
    TCP|REP: E_BROKEN_PIPE,
  },
  errno.ENOBUFS: {
    UDP: E_BUFFER_FULL,
    TCP|LIS: E_CONN_RESET,
  },
  errno.EAGAIN: {
    UDP|REP: E_BUFFER_FULL,
    UDP|BRD: E_BUFFER_FULL,
  },
  errno.EWOULDBLOCK: {
    UDP|REP: E_BUFFER_FULL,
    UDP|BRD: E_BUFFER_FULL,
  },
  errno.ECONNREFUSED: {
    UDP|REP: E_CLIENT_UNREACHABLE,
    UDP|BRD: E_CLIENT_UNREACHABLE,
    UDP|LIS: E_CONN_RESET,
  },
  errno.ECONNRESET: {
    UDP|REP: E_CLIENT_UNREACHABLE,
    UDP|BRD: E_CLIENT_UNREACHABLE,
    UDP|LIS: E_CONN_RESET,
    TCP: E_CONN_RESET,
  },
  errno.ENETUNREACH: {
    UDP|REP: E_CLIENT_UNREACHABLE,
    UDP|BRD: E_CLIENT_UNREACHABLE,
    UDP|LIS: E_CONN_RESET,
    TCP|REP: E_UNREACHABLE,
  },
  errno.EHOSTUNREACH: {
    UDP|REP: E_CLIENT_UNREACHABLE,
    UDP|BRD: E_CLIENT_UNREACHABLE,
    TCP|REP: E_UNREACHABLE,
  },
  errno.ECONNABORTED: {
    TCP: E_CONN_RESET,
  },
  errno.EINTR: {
    UDP|LIS: E_INTERRUPTED,
  },
  errno.EMFILE: {
    TCP|LIS: E_NO_FILES,
  },
  errno.ENFILE: {
    TCP|LIS: E_NO_FILES,
  },
  errno.EBADF: {
    LIS: E_SHUTDOWN,
    UDP|REP: E_SOCKET_CLOSED,
    UDP|BRD: E_SOCKET_CLOSED,
  },
  errno.ENOTSOCK: {
    LIS: E_SHUTDOWN,
    UDP|REP: E_SOCKET_CLOSED,
    UDP|BRD: E_SOCKET_CLOSED,
  },
  errno.ETIMEDOUT: {
    TCP: E_TIMEOUT,
  },
}.items():
  ERRNO_ECODES[_k] = tuple(_v.items())
del(_k, _v)

def errno_to_ecode(flag: EFlag, errno: int|None) -> ECode|None:
  if errno is None:
    return None
  try:
    base = ERRNO_ECODES[errno]
  except IndexError:
    return
  if base:
    for key, code in base:
      if key in flag:
        return code

def get_ecode(flag: EFlag, exc: Exception) -> ECode:
  if (code := EXCTYPE_ECODES.get(type(exc))) is not None:
    return code
  if isinstance(exc, OSError):
    if (code := errno_to_ecode(flag, exc.errno)) is not None:
      return code
  return E_UNKNOWN

__all__ += ['get_ecode']

ECODE_LOGLEVELS: list[None|tuple[tuple[EFlag, int], ...]] = [None] * (max(ECode) + 1)

for _k, _v in {
  E_BLOCKED             : {ANY: logging.WARNING},
  E_BROKEN_PIPE         : {ANY: logging.DEBUG},
  E_BUFFER_FULL         : {ANY: logging.WARNING},
  E_CLIENT_UNREACHABLE  : {ANY: logging.DEBUG},
  E_CONN_RESET          : {ANY: logging.DEBUG},
  E_INTERRUPTED         : {ANY: logging.DEBUG},
  E_NO_FILES            : {ANY: logging.ERROR},
  E_PAYLOAD_TOO_LARGE   : {ANY: logging.WARNING},
  E_PREMATURE_EOF       : {ANY: logging.DEBUG},
  E_QUEUE_FULL          : {ANY: logging.CRITICAL},
  E_SHUTDOWN            : {ANY: logging.NOTSET},
  E_SOCKET_CLOSED       : {ANY: logging.DEBUG},
  E_TIMEOUT             : {TCP|LIS: logging.NOTSET, REP: logging.WARNING, ANY: logging.DEBUG},
  E_UNKNOWN             : {ANY: logging.ERROR},
  E_UNREACHABLE         : {ANY: logging.WARNING},
  E_NO_MULTI_SUPPORT    : {ANY: logging.ERROR},
  E_QUEUE_SHUTDOWN      : {ANY: logging.WARNING},
  E_NO_STREAM_UNLIMITED : {ANY: logging.WARNING},
  E_STREAM_CONSUMED     : {ANY: logging.ERROR},
}.items():
  ECODE_LOGLEVELS[_k] = tuple(_v.items())

del(_k, _v)

def ecode_loglevel(flag: EFlag, code: ECode, default: int = logging.WARNING) -> int:
  if base := ECODE_LOGLEVELS[code]:
    for key, level in base:
      if key in flag:
        return level
  return default

ECODE_MESSAGES = {
  UDP|LIS: {
    E_QUEUE_FULL: 'Listener queue full! Dropped UDP message from {addr_str}',
    E_QUEUE_SHUTDOWN: 'Worker queue shutting down! Dropped UDP message from {addr_str}',
    E_BUFFER_FULL: 'Kernel UDP buffer full (ENOBUFS). Dropping packet and throttling from {addr_str}',
    E_CONN_RESET: 'Asynchronous network error dropped by listener from {addr_str}: {exc!r}',
    E_PAYLOAD_TOO_LARGE: 'UDP payload of {datasize} bytes exceeds max {maxsize}',
    E_UNKNOWN: 'Unexpected UDP socket error encountered from {addr_str}: {exc!r}',
  },
  TCP|LIS: {
    E_QUEUE_FULL: 'Worker queue full! Hard-dropping inbound TCP connection transaction allocation.',
    E_QUEUE_SHUTDOWN: 'Worker queue shutting down! Dropped inbound TCP connection.',
    E_NO_FILES: 'Process file descriptor limit reached (EMFILE/ENFILE)! Throttling accept loop for {settings.TCP_NOFILES_COOLOFF}s: {exc!r}',
    E_CONN_RESET: 'Remote client connection aborted or dropped by peer before handshake completion: {exc!r}',
    E_TIMEOUT: 'Inbound TCP socket accept call timed out after idling for {settings.TCP_ACCEPT_TIMEOUT}s',
    E_UNKNOWN: 'Unexpected internal TCP socket accept sub-system error: {exc!r}',
  },
  UDP|REQ: {
    E_PAYLOAD_TOO_LARGE: 'UDP request of {datasize} bytes exceeds max {maxsize}',
    E_NO_STREAM_UNLIMITED: 'Cannot stream with no maxsize: STREAM_UNLIMITED not set',
    E_UNKNOWN: 'Unexpected socket error reading UDP request: {exc!r}',
  },
  TCP|REQ: {
    E_TIMEOUT: 'Stream read timed out after {settings.TCP_READ_TIMEOUT}s',
    E_PREMATURE_EOF: 'Client closed link early mid-frame (Premature EOF)',
    E_CONN_RESET: 'Link connection dropped or reset by peer',
    E_PAYLOAD_TOO_LARGE: 'TCP payload of {datasize} bytes exceeds max {maxsize}',
    E_NO_STREAM_UNLIMITED: 'Cannot stream with no maxsize: STREAM_UNLIMITED not set',
    E_NO_MULTI_SUPPORT: 'Cannot read multi-chunk data: MULTI_OK flag disabled',
    E_STREAM_CONSUMED: 'TCP request stream has already been consumed',
    E_UNKNOWN: 'Unexpected socket read failure: {exc!r}',
  },
  UDP|REP: {
    E_CLIENT_UNREACHABLE: 'Could not send UDP reply to {addr_str}: Client unreachable ({exc.strerror})',
    E_BUFFER_FULL: 'Outbound UDP buffer full. Dropped reply to {addr_str}',
    E_BLOCKED: 'Outbound firewall or routing rules blocked reply to {addr_str}',
    E_SOCKET_CLOSED: 'Unexpected socket error sending UDP reply to {addr_str}: {exc!r}',
    E_PAYLOAD_TOO_LARGE: 'UDP response of {datasize} bytes exceeds max {maxsize}',
    E_NO_MULTI_SUPPORT: 'Multi-chunk sequence sent over non-multi transport to {addr_str}',
    E_UNKNOWN: 'Unexpected socket error sending UDP reply to {addr_str}: {exc!r}',
  },
  TCP|REP: {
    E_TIMEOUT: 'TCP write timed out to {addr_str} after {settings.TCP_WRITE_TIMEOUT}s',
    E_BROKEN_PIPE: 'Failed to send TCP response to {addr_str}: Client closed link prematurely (Broken Pipe)',
    E_CONN_RESET: 'Failed to send TCP response to {addr_str}: Connection reset by peer',
    E_UNREACHABLE: 'Failed to send TCP response to {addr_str}: Client host network unreachable',
    E_BLOCKED: 'Failed to send TCP response to {addr_str}: Outbound firewall rule blocked write',
    E_PAYLOAD_TOO_LARGE: 'TCP response of {datasize} bytes exceeds max {maxsize}',
    E_NO_MULTI_SUPPORT: 'Multi-chunk sequence sent over non-multi transport to {addr_str}',
    E_UNKNOWN: 'Unexpected socket error sending TCP response to {addr_str}: {exc!r}',
  },
  UDP|BRD: {
    E_QUEUE_FULL: 'Broadcast queue full! Dropped outbound UDP broadcast to {addr_str}',
    E_QUEUE_SHUTDOWN: 'Broadcast queue shutdown ({state.name})! Dropped outbound UDP broadcast to {addr_str}',
    E_CLIENT_UNREACHABLE: 'Broadcast frame unreachable to {addr_str}: {exc.strerror}',
    E_BUFFER_FULL: 'Outbound network buffer saturated. Dropped broadcast chunk to {addr_str}',
    E_BLOCKED: 'Outbound permission rules blocked broadcast chunk to {addr_str}',
    E_SOCKET_CLOSED: 'Broadcast shared socket closed mid-flight while sending to {addr_str}',
    E_PAYLOAD_TOO_LARGE: 'UDP broadcast of {datasize} bytes exceeds max {maxsize}',
    E_UNKNOWN: 'Unexpected socket error during broadcast frame delivery to {addr_str}: {exc!r}',
  },
}

def log_ecode_exc(
  logger: logging.Logger,
  eflag: EFlag,
  code: ECode,
  exc: Exception,
  **fmtkw,
) -> None:
  "If code has an operative log level, then format and log message"
  if level := ecode_loglevel(eflag, code):
    msg = format_ecode_message(eflag, code, exc, **fmtkw)
    logger.log(level, msg, exc_info=code is E_UNKNOWN)

def log_ecode_msg(
  logger: logging.Logger,
  eflag: EFlag,
  code: ECode,
  msg: str,
) -> None:
  "If code has an operative log level, then log the raw message"
  if level := ecode_loglevel(eflag, code):
    logger.log(level, msg, exc_info=code is E_UNKNOWN)

def format_ecode_message(
  eflag: EFlag,
  code: ECode,
  exc: Exception,
  **fmtkw,
) -> str:
  "Find and format the error message for a code with the kwargs"
  fmtkw = exc_message_fmtkw(exc=exc, **fmtkw)
  base = ECODE_MESSAGES[eflag]
  try:
    msg = base[code]
  except KeyError:
    msg = base[E_UNKNOWN]
  return msg.format(**fmtkw)

def exc_message_fmtkw(
  exc: Exception,
  *,
  addr: WireAddr|None = None,
  include_port: bool = False,
  datasize: int|None = None,
  maxsize: int|None = None,
  **fmtkw,
):
  "Get the clean kwargs for formatting an error message"
  return fmtkw | dict(
    exc=exc,
    settings=settings,
    addr_str=format_addr_str(addr, include_port=include_port),
    datasize=datasize or 0,
    maxsize=maxsize or 0)

def format_addr_str(addr: WireAddr | None, *, include_port: bool = False) -> str:
  if not addr:
    return 'unknown'
  try:
    if include_port and len(addr) > 1 and addr[1]:
      return f'{addr[0]}:{addr[1]}'
    return str(addr[0])
  except (IndexError, TypeError, KeyError):
    return 'unknown'

__all__ += [
  'ecode_loglevel',
  # 'log_ecode_exc',
  # 'log_ecode_msg',
  'format_ecode_message',
  'format_addr_str',
]

class observers:
  @classmethod
  def observe_ecode(cls, code: enum.IntEnum) -> None:
    if cls.ecode is not None:
      cls.ecode(code)
  @classmethod
  def transcount_inc(cls) -> None:
    if cls.conncount is not None:
      cls.conncount[0]()
  @classmethod
  def transcount_dec(cls) -> None:
    if cls.conncount is not None:
      cls.conncount[1]()
  @classmethod
  def register_ecode_observer(cls, observer: Callable[[ECode], None]) -> None:
    cls.ecode = observer
  @classmethod
  def deregister_ecode_observer(cls) -> None:
    cls.ecode = None
  @classmethod
  def register_conncount_observer(cls, inc: Callable[[], None], dec: Callable[[], None]) -> None:
    cls.conncount = inc, dec
  @classmethod
  def deregister_conncount_observer(cls) -> None:
    cls.conncount = None
  ecode: Callable[[enum.IntEnum], None] | None = None
  conncount: tuple[Callable[[], None], Callable[[], None]]|None = None

__all__ += ['observers']

if TYPE_CHECKING:
  @overload
  def observe_ecode(code: enum.IntEnum) -> None: ...
  @overload
  def transcount_inc() -> None: ...
  @overload
  def transcount_dec() -> None: ...

observe_ecode = observers.observe_ecode
transcount_inc = observers.transcount_inc
transcount_dec = observers.transcount_dec

__all__ += ['observe_ecode', 'transcount_inc', 'transcount_dec']