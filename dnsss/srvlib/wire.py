from __future__ import annotations

import enum
import logging
import socket
from ipaddress import IPv4Network, ip_address, ip_network
from socket import AddressFamily, SocketKind
from typing import (TYPE_CHECKING, Any, ClassVar, Final, Generator, Iterable,
                    Iterator, Literal, NamedTuple, Protocol)
lazy import queue
lazy import struct
lazy import time
lazy from pathlib import Path
lazy from threading import Event, Lock, Semaphore, Thread

from pydantic import (AliasChoices, BaseModel, Field, IPvAnyAddress, field_validator,
                      IPvAnyNetwork)

from . import settings
from .errors import *
from .lifecycle import DefaultFSM, DefaultSupervisor, DefaultSupervisorDelegateMixin
from .types import *
lazy from .worker import TaskResult

if TYPE_CHECKING:
  from .worker import Queueish

__all__ = (
  'TCPListener',
  'TCPRequest',
  'TCPResponse',
  'UDPBroadcaster',
  'UDPListener',
  'UDPRequest',
  'UDPResponse',
  'WFlag',
  'WireBind',
  'WireBroadcaster',
  'WireListener',
  'WireProto',
  'WireTransaction',
  'WTCode')

logger: Final = logging.getLogger(__name__)
UDSADDR: Final[WireAddr] = '127.0.0.1', 0
UDSACL: Final[list[IPv4Network]] = [ip_network('127.0.0.1/32')]
LENFMT: Final[bytes] = b'!H'
LENLEN: Final[Literal[2]] = 2
STREAM_CONSUMED: Final = sentinel('STREAM_CONSUMED')
LISTENER_CLASSES: list[type[WireListener]|None] = [None] * 3
REQUEST_CLASSES: list[type[WireRequest]|None] = [None] * 3
RESPONSE_CLASSES: list[type[WireResponse]|None] = [None] * 3
BROADCASTER_CLASSES: list[type[WireBroadcaster]|None] = [None] * 3
BROADCAST_CLASSES: list[type[WireBroadcast]|None] = [None] * 3

class WireProto(enum.StrEnum):
  UDP = 'UDP'
  TCP = 'TCP'

  def __index__(self) -> int:
    """
    >>> int(WireProto.TCP)
    2
    >>> EFlag(int(WireProto.TCP))
    <EFlag.TCP: 2>
    >>> EFlag[WireProto.TCP]
    <EFlag.TCP: 2>
    >>> WireProto[EFlag.TCP.name]
    <WireProto.TCP: 'TCP'>
    """
    return EFlag[self].value

class WTCode(enum.IntEnum):
  "WireTransaction result code"
  SUCCESS = 0
  DROP_TTL_EXPIRED = 1
  DROP_ACL_DENIED = 2
  ABORT_TIMEOUT = 3
  ABORT_CLIENT_ERROR = 4
  ABORT_UNHANDLED = 5
  UNKNOWN = 6

class WFlag(enum.IntFlag):
  "Flags for WireRequest & WireResponse"
  W_NONE = 0
  W_NO_PREFIX = 1
  "Skip reading/writing the first 2 bytes of TCP packets as the body length"
  W_MULTI_OK = 2
  "Allow sending/receiving os multiple packets"
  W_STREAM_UNLIMITED = 4
  "Allow streaming of unlimited size in req.iterdata()"
  W_DATA_SENT = 8
  "Indicates some data has been sent on the response"
  W_CLOSED = 16
  "Indicates the close() method has been called on the reponse"

W_NONE: Final = WFlag.W_NONE
W_NO_PREFIX: Final = WFlag.W_NO_PREFIX
W_MULTI_OK: Final = WFlag.W_MULTI_OK
W_STREAM_UNLIMITED: Final = WFlag.W_STREAM_UNLIMITED
W_DATA_SENT: Final = WFlag.W_DATA_SENT
W_CLOSED: Final = WFlag.W_CLOSED

class WireRequest(Protocol):
  MAXSIZE: ClassVar[int] = ...
  flags: WFlag = ...
  addr: WireAddr = ...
  def data(self) -> bytes: ...
  def iterdata(self, chunksize: int|None = None, maxsize: int|None = None) -> Iterator[bytes]:
    """
    If maxsize is not set (None), it defaults to self.MAXSIZE. A value <= 0
    means no limit, which requires the W_STREAM_UNLIMITED flag, otherwise
    StreamUnlimitedUnsupported is raised.

    If the total data size exceeds maxsize, PayloadTooLarge is raised.

    If the total data size exceeds self.MAXSIZE, the W_MULTI_OK flag must be set,
    otherwise MultipartUnsupported is raised. This flag is on by default for TCP.
    """

class WireResponse(Protocol):
  MAXSIZE: ClassVar[int] = ...
  flags: WFlag = ...
  addr: WireAddr = ...
  def send(self, data: Sendable) -> None: ...
  def close(self, *, reject: bool = False) -> None: ...

class WireBroadcast(Protocol):
  MAXSIZE: ClassVar[int] = ...
  def run(self) -> TaskResult[WTCode]: ...

class WireDispatcher(Protocol):
  REQFLAGS: ClassVar[WFlag] = ...
  "Class-level flags to add to requests when constructed"
  REPFLAGS: ClassVar[WFlag] = ...
  "Class-level flags to add to responses when constructed"
  def dispatch(self, req: WireRequest, rep: WireResponse) -> None: ...

class WireTransaction(NamedTuple):
  req: WireRequest
  rep: WireResponse
  dispatcher: WireDispatcher
  acl: list[IPvAnyNetwork]
  release_cb: Callback|None
  created_at: float

  def run(self) -> TaskResult[WTCode]:
    """
    Executes the transaction lifecycle and returns a result.
    """
    transcount_inc()
    try:
      if self.expired():
        return TaskResult(WTCode.DROP_TTL_EXPIRED)
      if not self.aclcheck():
        self.rep.close(reject=True)
        return TaskResult(WTCode.DROP_ACL_DENIED)
      self.dispatcher.dispatch(self.req, self.rep)
      return TaskResult(WTCode.SUCCESS)
    except TimeoutError:
      return TaskResult(WTCode.ABORT_TIMEOUT)
    except ClientConnectionError as exc:
      return TaskResult(WTCode.ABORT_CLIENT_ERROR, exc, logging.DEBUG)
    finally:
      self.rep.close()
      if self.release_cb is not None:
        self.release_cb()
      transcount_dec()

  def aclcheck(self) -> bool:
    ip = ip_address(self.req.addr[0])
    return any(ip.version == net.version and ip in net for net in self.acl)

  def expired(self) -> bool:
    return time.monotonic() - self.created_at > settings.WIRE_TRANSACTION_TTL

  def __str__(self) -> str:
    return f'{type(self).__name__} from {format_addr_str(self.req.addr)}'

class Inflight:
  __slots__ = ('count', 'lock', 'empty', 'connpool', 'on_empty')

  def __init__(
    self,
    *,
    connpool: Semaphore|None = None,
    on_empty: Callback|None = None,
  ) -> None:
    self.count = 0
    self.lock = Lock()
    self.empty = Event()
    self.empty.set()
    self.connpool = connpool
    self.on_empty = on_empty

  def release(self) -> None:
    fire_cb = False
    with self.lock:
      if self.count > 0:
        self.count -= 1
      if self.count == 0:
        self.empty.set()
        fire_cb = True
    if self.connpool is not None:
      self.connpool.release()
    if fire_cb and self.on_empty is not None:
      self.on_empty()

  def inc(self) -> None:
    with self.lock:
      self.count += 1
      self.empty.clear()

class InflightMixin:
  fsm: DefaultFSM
  inflight: Inflight|None
  gracecheck_timeout: float
  __slots__ = ()

  def _check_drained(self) -> None:
    """
    Waits for in-flight transactions to finish before closing the socket.
    Interruptible if an external event arrives.
    """
    if (
      self.inflight is None or
      self.inflight.empty.is_set() or
      self.fsm.wait(timeout=self.gracecheck_timeout) or
      self.inflight.empty.is_set()
    ):
      return
    with self.inflight.lock:
      remaining = self.inflight.count
    logger.debug(f'Soft Drain {remaining} transactions still active')
    self.fsm.emit(self.fsm.Event.CONTINUEGRACE)

  def _inflight_on_empty(self) -> Callback:
    "Builds the on_empty callback for the Inflight constructor"
    def on_empty(*, fsm=self.fsm) -> None:
      if fsm.state is fsm.State.GRACEPERIOD:
        fsm.emit(fsm.Event.CONTINUEGRACE)
    return on_empty

class WireListener(InflightMixin, DefaultSupervisorDelegateMixin):
  SK: ClassVar[SocketKind]
  PROTO: ClassVar[WireProto]
  EFLAG: ClassVar[EFlag] = LIS
  REQFLAGS: ClassVar[WFlag] = W_NONE
  "Class-level flags to add to requests when constructed"
  REPFLAGS: ClassVar[WFlag] = W_NONE
  "Class-level flags to add to responses when constructed"
  __slots__ = (
    'name', 'bind', 'dispatcher', 'queue', 'connpool',
    'reqflags', 'repflags', 'sock', 'thread',
    'inflight', 'gracecheck_timeout', 'supervisor')

  def __init__(
    self,
    bind: WireBind|Any,
    queue: Queueish,
    dispatcher: WireDispatcher,
    connpool: Semaphore|None = None,
    reqflags: WFlag = W_NONE,
    repflags: WFlag = W_NONE,
    name: str|None = None,
    gracecheck_timeout: float = 2.0,
    drain_deadline: float|None = None,
    shutdown_timeout: float|None = None,
  ) -> None:
    self.name = name
    self.bind = WireBind.model_validate(bind)
    self.dispatcher = dispatcher
    self.queue = queue
    self.connpool = connpool
    self.reqflags = reqflags|self.REQFLAGS|dispatcher.REQFLAGS
    self.repflags = repflags|self.REPFLAGS|dispatcher.REPFLAGS
    self.sock: Socket|None = None
    self.thread: Thread|None = None
    self.gracecheck_timeout = gracecheck_timeout
    self.inflight: Inflight|None = None
    self.supervisor = self.Supervisor(
      listener=self,
      drain_deadline=drain_deadline,
      shutdown_timeout=shutdown_timeout)

  @property
  def running(self) -> bool:
    return (state := self.state) is state.RUNNING or state is state.STARTING

  @property
  def acl(self) -> list[IPvAnyNetwork]:
    return UDSACL if self.bind.is_uds else self.bind.acl

  @property
  def sockname(self) -> WireAddr|str|None:
    if self.running and (sock := self.sock) is not None:
      return sock.getsockname()

  def _submit(self, req: WireRequest, rep: WireResponse) -> None:
    if inflight := self.inflight:
      release = inflight.release
      inflight.inc()
    else:
      release = None
    try:
      self.queue.put_nowait(self._transaction(req, rep, release_cb=release))
    except:
      if release is not None:
        release()
      rep.close(reject=True)
      raise

  def _transaction(self, req: WireRequest, rep: WireResponse, *, release_cb: Callback|None) -> WireTransaction:
    req.flags |= self.reqflags
    rep.flags |= self.repflags
    rep.flags &= ~(W_CLOSED|W_DATA_SENT)
    return WireTransaction(
      req=req,
      rep=rep,
      dispatcher=self.dispatcher,
      acl=self.acl,
      release_cb=release_cb,
      created_at=time.monotonic())

  def _get_ecode(self, exc: Exception) -> ECode:
    return self.EFLAG.ecode(exc)

  def _loop(self) -> None:
    raise NotImplementedError

  def _start_thread(self) -> None:
    if self.thread and self.thread.is_alive():
      logger.warning(f'Ignoring redundant call to start() -- already running')
      return
    self.thread = Thread(target=self._loop, name=self.name)
    self.thread.start()

  def _setup_extra(self) -> None:
    pass

  def _setup_socket(self) -> None:
    self.sock = socket.socket(self.bind.af, self.SK)
    if self.bind.is_uds:
      path = self.bind.bind
      if path.exists():
        try:
          path.unlink()
        except OSError:
          pass
      self.sock.bind(str(path))
      try:
        path.chmod(0o660)
      except OSError:
        pass
    else:
      self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      self.sock.bind((str(self.bind.ip), self.bind.port))
    if not self.acl:
      logger.warning(f'Empty network ACL, all connections will be dropped.')

  def _setup_inflight(self) -> None:
    self.inflight = Inflight(
      connpool=self.connpool,
      on_empty=self._inflight_on_empty())
    
  def _drain_socket(self) -> None:
    try:
      # Stop incoming data to unblock recvfrom/accept immediately,
      # but preserve the file descriptor so workers can still send out
      # responses. This has the side-effect of return (b'', None) for
      # UDP sock.recvfrom(), and raising EINVAL for TCP sock.accept(),
      # which must be handled appropriately.
      #
      # NB: This was previously in an outer drain() method as opposed to the
      # FSM state callbacks, since it must be initiated by a separate thread
      # as UDP recv is completely blocking. In that case, it was important
      # to also emit the FSM drain event *before* sending SHUT_RD to the
      # socket, so the FSM state is updated before the kernel unblocks the
      # system call, otherwise the TCP listener will log EINVAL[22]
      # as E_UNKNOWN instead of E_SHUTDOWN.
      # 
      # We have since moved to a separate background thread, so none of
      # the FSM callbacks block.
      self.sock.shutdown(socket.SHUT_RD)
    except OSError:
      pass
    if self.bind.is_uds and self.bind.bind.exists():
      try:
        self.bind.bind.unlink()
      except OSError:
        pass

  def _close_socket(self) -> None:
    if self.sock is not None:
      try:
        self.sock.close()
      except OSError:
        pass
    self.sock = None

  def _join_thread(self) -> None:
    if self.thread and self.thread.is_alive():
      self.thread.join(timeout=self.supervisor.shutdown_timeout)

  class Supervisor(DefaultSupervisor):
    def __init__(self, listener: WireListener, **kw) -> None:
      State = self.State
      actions={
        State.STARTING: [
          listener._setup_extra,
          listener._setup_socket,
          listener._setup_inflight,
          listener._start_thread,
        ],
        State.RUNNING: [],
        State.DRAINING: [
          listener._drain_socket,
        ],
        State.GRACEPERIOD: [
          listener._check_drained,
        ],
        State.STOPPING: [
          listener._close_socket,
          listener._join_thread,
        ],
      }
      fsm = self.FSM(name=listener.name, actions=actions)
      super().__init__(fsm, **kw)

class UDPListener(WireListener):
  EFLAG: ClassVar = UDP|LIS
  SK: ClassVar = socket.SOCK_DGRAM
  PROTO: ClassVar = WireProto.UDP
  __slots__ = ()

  def _loop(self) -> None:
    while self.running:
      self._recv_next()

  def _recv_next(self) -> None:
    addr: WireAddr|None = None
    maxsize = REQUEST_CLASSES[UDP].MAXSIZE
    datasize = None
    try:
      data, addr = self.sock.recvfrom(maxsize + 1)
      if not data and addr is None:
        return
      if (datasize := len(data)) > maxsize:
        raise PayloadTooLarge
      if addr == '' and self.bind.is_uds:
        addr = UDSADDR
      self._submit(
        REQUEST_CLASSES[UDP](addr, data),
        RESPONSE_CLASSES[UDP](addr, self.sock))
    except Exception as exc:
      self._handle_exc(exc, addr=addr, datasize=datasize, maxsize=maxsize)

  def _handle_exc(self, exc: Exception, **fmtkw) -> None:
    observe_ecode(code := self._get_ecode(exc))
    code.logexc(logger, self.EFLAG, exc, **fmtkw)
    if code is E_BUFFER_FULL:
      time.sleep(settings.UDP_NOBUFS_COOLOFF)

  def _setup_extra(self) -> None:
    super()._setup_extra()
    if self.connpool is not None:
      logger.warning(f'connpool will be ignored for {self.PROTO} communication')
      self.connpool = None

LISTENER_CLASSES[UDP] = UDPListener

class TCPListener(WireListener):
  EFLAG: ClassVar = TCP|LIS
  SK: ClassVar = socket.SOCK_STREAM
  PROTO: ClassVar = WireProto.TCP
  REPFLAGS: ClassVar = W_MULTI_OK
  REQFLAGS: ClassVar = W_MULTI_OK
  __slots__ = ()

  def _loop(self) -> None:
    while self.running:
      if self.connpool:
        if not self.connpool.acquire(timeout=settings.TCP_ACQUIRE_TIMEOUT):
          continue
      self._accept_next()

  def _accept_next(self) -> None:
    conn: Socket|None = None
    try:
      conn, addr = self.sock.accept()
      # Clear our short timeout from the base socket that we set in order to
      # make sock.accept() non-blocking.
      conn.settimeout(None)
      if addr == '' and self.bind.is_uds:
        addr = UDSADDR
    except Exception as exc:
      if self.connpool:
        self.connpool.release()
      self._handle_exc(conn, exc)
      return
    try:
      self._submit(
        REQUEST_CLASSES[TCP](addr, conn),
        RESPONSE_CLASSES[TCP](addr, conn))
    except Exception as exc:
      self._handle_exc(conn, exc)

  def _handle_exc(self, conn: Socket|None, exc: Exception) -> None:
    if conn:
      try:
        conn.close()
      except OSError:
        pass
    code = self._get_ecode(exc)
    if code is not E_TIMEOUT:
      # A timeout error is normal behavior sonce we set a short timeout
      # on the core socket to make accept() non-blocking.
      observe_ecode(code)
    code.logexc(logger, self.EFLAG, exc)
    if code is E_NO_FILES:
      time.sleep(settings.TCP_NOFILES_COOLOFF)

  def _get_ecode(self, exc: Exception) -> ECode:
    if isinstance(exc, OSError) and not self.running:
      return E_SHUTDOWN
    return super()._get_ecode(exc)

  def _setup_extra(self) -> None:
    super()._setup_extra()
    if self.connpool is None:
      logger.warning(
        f'No connpool provided for {self.PROTO} listener, '
        f'resource exhaustion possible')

  def _setup_socket(self) -> None:
    super()._setup_socket()
    # Set a short default timeout on the base socket, so sock.accept()
    # will not block.
    self.sock.settimeout(settings.TCP_ACCEPT_TIMEOUT)
    self.sock.listen(settings.TCP_LISTEN_BACKLOG)

LISTENER_CLASSES[TCP] = TCPListener

class RequestHandleExcMixin:
  EFLAG: ClassVar[EFlag]
  addr: WireAddr
  __slots__ = ()

  def _handle_exc(self, exc: Exception, **fmtkw) -> None:
    "Generic exc handler for TCP/UDP requests"
    observe_ecode(code := (eflag := self.EFLAG).ecode(exc))
    msg = code.format_message(eflag, exc, addr=self.addr, **fmtkw)
    code.logmsg(logger, eflag, msg)
    # Reading request data occurs within a transaction, by downstream
    # dispatching code, so it should raise for the caller to handle.
    if isinstance(exc, (OSError, ValueError, ClientConnectionError)):
      # Only wrap in ClientConnectionError for certain errors, which excludes
      # MultipartUnsupported and StreamUnlimitedUnsupported, which are more likely
      # programming/configuration mistakes, i.e. server errors, than client errors.
      addr_str = format_addr_str(self.addr)
      msg = f'Failed to read request payload from {addr_str}: {msg}'
      raise ClientConnectionError(msg) from exc
    raise exc

class UDPRequest(RequestHandleExcMixin):
  MAXSIZE: ClassVar[int] = settings.UDP_MAXLEN
  EFLAG: ClassVar[EFlag] = UDP|REQ
  __slots__ = ('addr', '_data', 'flags')

  def __init__(self, addr: WireAddr, data: bytes, *, flags: WFlag = W_NONE) -> None:
    self.addr = addr
    self._data = data
    self.flags = flags

  def data(self) -> bytes:
    return self._data

  def iterdata(self, chunksize: int|None = None, maxsize: int|None = None) -> Generator[bytes]:
    datasize = None
    try:
      if maxsize is None:
        maxsize = self.MAXSIZE
      elif maxsize <= 0 and W_STREAM_UNLIMITED not in self.flags:
        raise StreamUnlimitedUnsupported
      if (datasize := len(self._data)) > maxsize > 0:
        raise PayloadTooLarge
      chunksize = max(1, min(self.MAXSIZE, chunksize or self.MAXSIZE))
      yield from _iterchunks(self._data, chunksize)
    except Exception as exc:
      self._handle_exc(exc, datasize=datasize, maxsize=maxsize)
      raise # unreachable fallback

REQUEST_CLASSES[UDP] = UDPRequest

class TCPRequest(RequestHandleExcMixin):
  MAXSIZE: ClassVar[int] = settings.TCP_MAXLEN
  EFLAG: ClassVar[EFlag] = TCP|REQ
  __slots__ = ('addr', 'conn', '_data', 'flags')

  def __init__(
    self,
    addr: WireAddr,
    conn: Socket,
    *,
    flags: WFlag = W_NONE,
  ) -> None:
    self.addr = addr
    self.conn = conn
    self.flags = flags
    self._data: bytes|None = None

  def data(self) -> bytes:
    datasize = None
    try:
      if self._data is STREAM_CONSUMED:
        raise StreamConsumed
      if self._data is None:
        self.conn.settimeout(settings.TCP_READ_TIMEOUT)
        if W_NO_PREFIX in self.flags:
          data = self._recv_upto(self.MAXSIZE + 1)
          if (datasize := len(data)) > self.MAXSIZE:
            raise PayloadTooLarge
          self._data = bytes(data)
        else:
          datasize = struct.unpack(LENFMT, self._recv_exact(LENLEN))[0]
          if datasize > self.MAXSIZE:
            raise PayloadTooLarge
          self._data = bytes(self._recv_exact(datasize))
    except Exception as exc:
      self._handle_exc(exc, datasize=datasize, maxsize=self.MAXSIZE)
      raise # unreachable fallback
    return self._data

  def iterdata(self, chunksize: int|None = None, maxsize: int|None = None) -> Generator[bytes]:
    datasize = None
    try:
      if self._data is STREAM_CONSUMED:
        raise StreamConsumed
      if maxsize is None:
        maxsize = self.MAXSIZE
      elif maxsize <= 0 and W_STREAM_UNLIMITED not in self.flags:
        raise StreamUnlimitedUnsupported
      chunksize = max(1, min(self.MAXSIZE, chunksize or self.MAXSIZE))

      if (data := self._data) is not None:
        if (datasize := len(data)) > maxsize > 0:
          raise PayloadTooLarge
        yield from _iterchunks(data, chunksize)
        return

      datasize = 0
      self._data = STREAM_CONSUMED
      self.conn.settimeout(settings.TCP_READ_TIMEOUT)

      if W_NO_PREFIX in self.flags:
        # Unprefixed stream: read until EOF (b'')
        while True:
          chunk = self.conn.recv(chunksize)
          if not chunk:
            break
          datasize += len(chunk)
          if datasize > self.MAXSIZE and W_MULTI_OK not in self.flags:
            raise MultipartUnsupported
          if datasize > maxsize > 0:
            raise PayloadTooLarge
          yield chunk
      else:
        # Length-prefixed frame: unpack 2-byte length and stream exact byte count
        datasize = struct.unpack(LENFMT, self._recv_exact(LENLEN))[0]
        if datasize > self.MAXSIZE and W_MULTI_OK not in self.flags:
          raise MultipartUnsupported
        if datasize > maxsize > 0:
          raise PayloadTooLarge
        remaining = datasize
        while remaining > 0:
          chunk = self.conn.recv(min(chunksize, remaining))
          if not chunk:
            raise PrematureEOFError
          remaining -= len(chunk)
          yield chunk
    except Exception as exc:
      self._handle_exc(exc, datasize=datasize, maxsize=maxsize)
      raise # unreachable fallback

  def _handle_exc(self, exc: Exception, **fmtkw) -> None:
    if type(exc) is not StreamUnlimitedUnsupported:
      self._data = STREAM_CONSUMED
    super()._handle_exc(exc, **fmtkw)

  def _recv_exact(self, count: int) -> bytearray:
    buf = self._recv_upto(count)
    if len(buf) < count:
      raise PrematureEOFError
    return buf

  def _recv_upto(self, limit: int) -> bytearray:
    buf = bytearray()
    while len(buf) < limit:
      chunk = self.conn.recv(limit - len(buf))
      if not chunk:
        break
      buf.extend(chunk)
    return buf

REQUEST_CLASSES[TCP] = TCPRequest

class UDPResponse:
  MAXSIZE: ClassVar[int] = settings.UDP_MAXLEN
  EFLAG: ClassVar[EFlag] = UDP|REP
  __slots__ = ('addr', 'sock', 'flags')

  def __init__(
    self,
    addr: WireAddr,
    sock: Socket,
    *,
    flags: WFlag = W_NONE,
  ) -> None:
    self.addr = addr
    self.sock = sock
    self.flags = flags

  def send(self, data: Sendable) -> None:
    # For consistency, we iterate over chunks of data, even though UDP cannot
    # support more than one chunk. This allows sender implementations to remain
    # protocol-agnostic, and to respect lazy evaluation of generators until the
    # last moment.
    chunks = (data,) if isinstance(data, (bytes, bytearray, memoryview)) else data
    for i, chunk in enumerate(chunks):
      datasize = None
      try:
        if i == 1:
          # If we have reached the second chunk, we cannot continue. Typically
          # this will raise an error, since the MULTI_OK flag is off by default
          # for UDP responses.
          if W_MULTI_OK not in self.flags:
            raise MultipartUnsupported
          # If for some reason, the MULTI_OK flag was set on the response, then
          # it is assumed an error should not be thrown. However, we cannot just
          # send rogue datagrams over the network, so we just stop quietly.
          break
        if (datasize := len(chunk)) > self.MAXSIZE:
          raise PayloadTooLarge
        self.sock.sendto(chunk, self.addr)
        self.flags |= W_DATA_SENT
      except Exception as exc:
        self._handle_exc(exc, datasize=datasize, maxsize=self.MAXSIZE)
        break

  def _handle_exc(self, exc: Exception, **fmtkw) -> None:
    observe_ecode(code := (eflag := self.EFLAG).ecode(exc))
    code.logexc(logger, eflag, exc, addr=self.addr, **fmtkw)

  def close(self, *, reject: bool = False) -> None:
    self.flags |= W_CLOSED

RESPONSE_CLASSES[UDP] = UDPResponse

class TCPResponse:
  MAXSIZE: ClassVar[int] = settings.TCP_MAXLEN
  EFLAG: ClassVar[EFlag] = TCP|REP
  # l_onoff = 1 (enable linger), l_linger = 0 (0-second timeout -> send RST)
  REJECTBUF: ClassVar[bytes] = struct.pack(b'2i', 1, 0)
  __slots__ = ('addr', 'conn', 'flags')

  def __init__(
    self,
    addr: WireAddr,
    conn: Socket,
    *,
    flags: WFlag = W_NONE,
  ) -> None:
    self.addr = addr
    self.conn = conn
    self.flags = flags

  def send(self, data: Sendable) -> None:
    for i, chunk in enumerate(self._as_chunks(data)):
      datasize = None
      try:
        if i == 1:
          if W_MULTI_OK not in self.flags:
            raise MultipartUnsupported
        if (datasize := len(chunk)) > self.MAXSIZE:
          raise PayloadTooLarge
        self.conn.settimeout(settings.TCP_WRITE_TIMEOUT)
        if W_NO_PREFIX in self.flags:
          payload = chunk
        else:
          # Prepend length
          payload = bytearray(LENLEN + datasize)
          struct.pack_into(LENFMT, payload, 0, datasize)
          payload[LENLEN:] = chunk
        self.conn.sendall(payload)
        self.flags |= W_DATA_SENT
      except Exception as exc:
        self._handle_exc(exc, datasize=datasize, maxsize=self.MAXSIZE)
        break

  def _handle_exc(self, exc: Exception, **fmtkw) -> None:
    observe_ecode(code := (eflag := self.EFLAG).ecode(exc))
    code.logexc(logger, eflag, exc, addr=self.addr, include_port=True, **fmtkw)

  def close(self, *, reject: bool = False) -> None:
    if W_CLOSED in self.flags:
      return
    try:
      if reject:
        self.conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, self.REJECTBUF)
      else:
        self.conn.shutdown(socket.SHUT_WR)
    except OSError:
      pass
    finally:
      try:
        self.conn.close()
      except OSError:
        pass
      finally:
        self.flags |= W_CLOSED

  def _as_chunks(self, data: Sendable) -> Iterable[ReadableBuffer]:
    if isinstance(data, (bytes, bytearray, memoryview)):
      # Auto-chunk the data
      return _iterchunks(data, self.MAXSIZE)
    # Data is pre-chunked
    return data

RESPONSE_CLASSES[TCP] = TCPResponse

class WireBroadcaster(InflightMixin, DefaultSupervisorDelegateMixin):
  SK: ClassVar[SocketKind]
  EFLAG: ClassVar[EFlag] = BRD
  PROTO: ClassVar[WireProto]
  __slots__ = (
    'name', 'queue', 'af', 'gracecheck_timeout',
    'sock', 'inflight', 'supervisor')

  def __init__(
    self,
    queue: Queueish,
    *,
    name: str|None = None,
    af: AddressFamily = socket.AF_INET,
    gracecheck_timeout: float = 2.0,
    drain_deadline: float|None = None,
    shutdown_timeout: float|None = None,
  ) -> None:
    self.queue = queue
    self.af = af
    self.name = name or f'Broadcaster-{hex(id(self))[:8]}'
    self.gracecheck_timeout = gracecheck_timeout
    self.sock: Socket|None = None
    self.inflight: Inflight|None = None
    self.supervisor = self.Supervisor(
      broadcaster=self,
      drain_deadline=drain_deadline,
      shutdown_timeout=shutdown_timeout)

  @property
  def running(self) -> bool:
    return (state := self.state) is state.RUNNING

  def send(self, msg: BcastMsg) -> bool:
    raise NotImplementedError

  def _setup_socket(self) -> None:
    self.sock = socket.socket(self.af, self.SK)

  def _setup_inflight(self) -> None:
    self.inflight = Inflight(on_empty=self._inflight_on_empty())

  def _close_socket(self) -> None:
    if self.sock is not None:
      try:
        self.sock.close()
      except OSError:
        pass
      self.sock = None

  class Supervisor(DefaultSupervisor):
    def __init__(self, broadcaster: WireBroadcaster, **kw) -> None:
      State = self.State
      actions = {
        State.STARTING: [
          broadcaster._setup_socket,
          broadcaster._setup_inflight,
        ],
        State.GRACEPERIOD: [
          broadcaster._check_drained,
        ],
        State.STOPPING: [
          broadcaster._close_socket,
        ],
      }
      fsm = self.FSM(name=broadcaster.name, actions=actions)
      super().__init__(fsm=fsm, **kw)

class UDPBroadcaster(WireBroadcaster):
  SK: ClassVar = SocketKind.SOCK_DGRAM
  EFLAG: ClassVar = UDP|BRD
  PROTO: ClassVar = WireProto.UDP
  __slots__ = ()

  def send(self, msg: BcastMsg) -> bool:
    addr = datasize = release = None
    maxsize = BROADCAST_CLASSES[UDP].MAXSIZE
    try:
      if not self.running:
        raise queue.ShutDown
      datasize = len(msg[0])
      bcast: UDPBroadcast = BROADCAST_CLASSES[UDP](sock=self.sock, msg=msg)
      addr = bcast.addrs and bcast.addrs[0] or None
      if inflight := self.inflight:
        release = bcast.release_cb = inflight.release
        inflight.inc()
      self.queue.put_nowait(bcast)
      return True
    except Exception as exc:
      if release is not None:
        release()
      self._handle_exc(exc, addr=addr, datasize=datasize, maxsize=maxsize)
      return False

  def _handle_exc(self, exc: Exception, **fmtkw) -> None:
    observe_ecode(code := (eflag := self.EFLAG).ecode(exc))
    code.logexc(logger, eflag, exc, state=self.state, **fmtkw)

BROADCASTER_CLASSES[UDP] = UDPBroadcaster

class UDPBroadcast:
  MAXSIZE: ClassVar[int] = settings.UDP_MAXLEN
  EFLAG: ClassVar[EFlag] = UDP|BRD
  __slots__ = ('sock', 'data', 'addrs', 'release_cb')

  def __init__(
    self,
    sock: Socket,
    msg: BcastMsg,
    release_cb: Callback|None = None,
  ) -> None:
    self.sock = sock
    self.data, addrs = msg
    self.addrs = tuple(addrs)
    self.release_cb = release_cb
    if len(self.data) > self.MAXSIZE:
      raise PayloadTooLarge

  def run(self) -> TaskResult[WTCode]:
    try:
      for addr in self.addrs:
        self.send_one(addr)
      return TaskResult(WTCode.SUCCESS)
    except Exception as exc:
      return TaskResult(WTCode.UNKNOWN, exc)
    finally:
      if self.release_cb is not None:
        self.release_cb()

  def send_one(self, addr: WireAddr) -> None:
    datasize = None
    try:
      datasize = len(self.data)
      self.sock.sendto(self.data, addr)
    except Exception as exc:
      self._handle_exc(exc, addr=addr, datasize=datasize, maxsize=self.MAXSIZE)

  def _handle_exc(self, exc: Exception, **fmtkw) -> None:
    observe_ecode(code := (eflag := self.EFLAG).ecode(exc))
    code.logexc(logger, eflag, exc, include_port=True, **fmtkw)

  def __str__(self) -> str:
    addr_str = format_addr_str(self.addrs and self.addrs[0] or None)
    s = f'{type(self).__name__} to {addr_str}'
    if len(self.addrs) > 1:
      s = f'{s} (and {len(self.addrs) - 1} others)'
    return s

BROADCAST_CLASSES[UDP] = UDPBroadcast

class WireBind(BaseModel, use_attribute_docstrings=True):
  ip: IPvAnyAddress = Field('127.0.0.1', validate_default=True)
  "The IP address to bind to"
  bind: WirePort|Path = Field(validation_alias=AliasChoices('bind', 'port'))
  "The port to listen on, or UDS path. A value of 0 will pick a random port"
  acl: list[IPvAnyNetwork] = Field(default_factory=list)
  "A list of IP/CIDRs to allow connections from. Default is to deny all"

  @property
  def port(self) -> Path|WirePort:
    return self.bind

  @property
  def af(self) -> AddressFamily:
    if isinstance(self.bind, Path):
      return AddressFamily.AF_UNIX
    if self.ip.version == 6:
      return AddressFamily.AF_INET6
    return AddressFamily.AF_INET

  @property
  def is_uds(self) -> bool:
    return self.af is AddressFamily.AF_UNIX

  @field_validator('bind', mode='after')
  @classmethod
  def _check_abspath[T: (WirePort, Path)](cls, value: T) -> T:
    if isinstance(value, Path) and not value.is_absolute():
      raise ValueError(f'Must be a port integer or absolute path')
    return value

def _iterchunks(data: ReadableBuffer, chunksize: int) -> Generator[bytes]:
  if chunksize >= (length := len(data)) > 0:
    yield data
    return
  for start in range(0, length, chunksize):
    yield data[start:start+chunksize]

def create_connpool(size: int|None = None) -> Semaphore:
  if size is None:
    size = settings.TCP_MAXCONN
  return Semaphore(max(1, min(size, settings.TCP_MAXCONN)))
