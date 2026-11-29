from __future__ import annotations

import logging
from typing import ClassVar
lazy import json
lazy from collections import deque
lazy from threading import Semaphore

lazy import dns.message
lazy import dns.rcode
lazy import dns.rrset
lazy from dns.message import Message

from . import settings
from .models import *
lazy from .algs import ResolverType
lazy from .srvlib import (LISTENER_CLASSES, W_NONE, WireListener, WireProto,
                          WireRequest, WireResponse, WorkerPool)

__all__ = ['DualServer']

logger = logging.getLogger(f'dnsss.server')
replog = logging.getLogger(f'dnsss.server.response')

class DualServer:

  def __init__(
    self,
    *,
    address: IPvAnyAddress,
    port: Port,
    resolver: ResolverType,
    workers: int = 4,
    reports: bool = False,
    table: bool = True,
  ) -> None:
    self.address = address
    self.port = port
    self.resolver = resolver
    self.workers = max(1, workers)
    self.reports: deque[dict] = deque(maxlen=None if reports else 0)
    self.table = table

  def start(self) -> None:
    logger.info(f'Listen: {self.address}:{self.port}')
    self.pool = WorkerPool(
      name='WirePool',
      pool_size=self.workers,
      queue_size=100)
    self.listeners: list[WireListener] = []
    for proto in WireProto:
      listener_class = LISTENER_CLASSES[proto]
      listener = listener_class(
        name=f'Listener-{proto}',
        bind=dict(
          ip=self.address,
          port=self.port,
          acl=['::/0' if self.address.version == 6 else '0.0.0.0/0']),
        dispatcher=Dispatcher(server=self, proto=proto),
        queue=self.pool,
        connpool=Semaphore(0x100) if proto == 'TCP' else None,
      )
      self.listeners.append(listener)
    self.pool.start()
    for listener in self.listeners:
      listener.start()

  def shutdown(self) -> None:
    for listener in self.listeners:
      listener.drain()
    self.pool.drain()
    for listener in self.listeners:
      listener.stop()
    self.pool.stop()

  def report(self, response: Response) -> None:
    data = dict(response=response.report())
    extra = data|dict(ername='')|data['response']|response.q.report()|dict(
      id=response.id,
      tag=response.tag,
      rrjson=json.dumps(response.rrset),
      arjson=json.dumps(response.arset),
      aujson=json.dumps(response.auset))
    replog.info('%(code)s', dict(code=response.code), extra=extra)
    data |= self.resolver.report(table=self.table)
    self.reports.append(dict(data))

class Dispatcher:
  REQFLAGS: ClassVar = W_NONE
  REPFLAGS: ClassVar = W_NONE

  def __init__(self, *, server: DualServer, proto: Proto) -> None:
    self.server = server
    self.proto = proto

  def dispatch(self, req: WireRequest, rep: WireResponse) -> None:
    data = req.data()
    try:
      msg = dns.message.from_wire(data)
    except Exception:
      logger.debug(f'Malformed payload', exc_info=True)
      return
    rpl = dns.message.make_response(msg)
    try:
      rrset = msg.question[0]
    except IndexError:
      rpl.set_rcode(dns.rcode.Rcode.FORMERR)
      rep.send(rpl.to_wire())
      return
    qname = rrset.name.to_text().lower()
    response = None
    if msg.edns >= 0 and settings.EDNS_BUFSIZE:
      rpl.use_edns(edns=0, payload=settings.EDNS_BUFSIZE)
    try:
      q = Question(
        id=msg.id,
        qname=qname,
        rdtype=rrset.rdtype.name,
        rdclass=rrset.rdclass.name,
        flags=msg.flags)
      response = self.server.resolver.query(q)
      logger.info(f'{q.id=} {response.id=}')
      response.proto = self.proto
      response.peer = req.addr[0]
      response.id = msg.id
      code = response.code
      rpl.flags |= response.flags
      if code is code.NOERROR:
        if q.rdtype is RdType.SVCB:
          code = code.NOTIMP
        else:
          self.addanswers(rpl, response)
      elif code is code.NXDOMAIN:
        self.addanswers(rpl, response)
    except:
      logger.exception(f'{response=}')
      code = Rcode.SERVFAIL
    rpl.set_rcode(int(code))
    rep.send(rpl.to_wire(max_size=rep.MAXSIZE, prefer_truncation=True))
    self.server.report(response)

  @classmethod
  def addanswers(cls, rpl: Message, response: Response) -> None:
    rpl.answer.extend(map(cls.strtorrset, response.rrset))
    rpl.additional.extend(map(cls.strtorrset, response.arset))
    rpl.authority.extend(map(cls.strtorrset, response.auset))

  @staticmethod
  def strtorrset(text: str):
    raw = text.split(maxsplit=4)
    raw[1] = int(raw[1])
    return dns.rrset.from_text(*raw)