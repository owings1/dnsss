from __future__ import annotations

import logging
from typing import ClassVar, Final
lazy import json
lazy from collections import deque
lazy from functools import partial

lazy import dns.message
lazy import dns.rcode
lazy import dns.rrset
lazy from dns.message import Message
lazy from pathlib import Path

from . import settings
from .models import *
lazy from .algs import ResolverType
lazy from .srvlib import (LISTENER_CLASSES, W_NONE, WireListener, WireProto,
                          WireRequest, WireResponse, WorkerPool,
                          create_connpool)

__all__ = ['DualServer']

logger: Final = logging.getLogger(f'dnsss.server')
replog: Final = logging.getLogger(f'dnsss.server.response')

class DualServer:

  def __init__(
    self,
    *,
    address: IPvAnyAddress,
    port: Port|Path,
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
    self.pool = WorkerPool(
      name='WirePool',
      pool_size=self.workers,
      queue_size=100)
    self.listeners: list[WireListener] = []
    acl = ['::/0' if self.address.version == 6 else '0.0.0.0/0']
    connpool = create_connpool(settings.TCP_MAXCONN)
    for proto in WireProto:
      if isinstance(self.port, Path) and proto is proto.UDP:
        port = Path(f'{self.port}.{proto.lower()}')
      else:
        port = self.port
      listener_class = LISTENER_CLASSES[proto]
      listener = listener_class(
        name=f'Listener-{proto}',
        bind=dict(ip=self.address, port=port, acl=acl),
        dispatcher=Dispatcher(server=self, proto=proto),
        queue=self.pool,
        connpool=connpool if proto is proto.TCP else None)
      listener.fsm.actions[listener.state.RUNNING].append(
        partial(self.listener_running, listener))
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

  def listener_running(self, listener: WireListener) -> None:
    if isinstance(sockname := listener.sockname, tuple):
      sockname = ':'.join(map(str, sockname))
    logger.info(f'Listening on {sockname} {listener.PROTO}')

class Dispatcher:
  REQFLAGS: ClassVar = W_NONE
  REPFLAGS: ClassVar = W_NONE

  def __init__(self, *, server: DualServer, proto: WireProto) -> None:
    self.server = server
    self.proto = proto

  def dispatch(self, req: WireRequest, rep: WireResponse) -> None:
    data = req.data()
    try:
      msg = dns.message.from_wire(data)
    except Exception:
      logger.debug(f'Malformed payload', exc_info=True)
      return
    reply = dns.message.make_response(msg)
    try:
      rrset = msg.question[0]
    except IndexError:
      reply.set_rcode(dns.rcode.Rcode.FORMERR)
      rep.send(reply.to_wire())
      return
    qname = rrset.name.to_text().lower()
    response = None
    if msg.edns >= 0 and settings.EDNS_BUFSIZE:
      reply.use_edns(edns=0, payload=settings.EDNS_BUFSIZE)
    try:
      q = Question(
        id=msg.id,
        qname=qname,
        rdtype=rrset.rdtype.name,
        rdclass=rrset.rdclass.name,
        flags=msg.flags)
      response = self.server.resolver.query(q)
      response.id = q.id
      response.proto = self.proto
      response.peer = req.addr[0]
      code = response.code
      reply.flags |= response.flags
      if code is code.NOERROR:
        if q.rdtype is RdType.SVCB:
          code = code.NOTIMP
        else:
          addanswers(reply, response)
      elif code is code.NXDOMAIN:
        addanswers(reply, response)
    except:
      logger.exception(f'{response=}')
      code = Rcode.SERVFAIL
    reply.set_rcode(int(code))
    rep.send(reply.to_wire(max_size=rep.MAXSIZE, prefer_truncation=True))
    if response is not None:
      self.report(response)

  def report(self, response: Response) -> None:
    data = dict(response=response.report())
    extra = data|dict(ername='')|data['response']|response.q.report()|dict(
      id=response.id,
      tag=response.tag,
      rrjson=json.dumps(response.rrset),
      arjson=json.dumps(response.arset),
      aujson=json.dumps(response.auset))
    replog.info('%(code)s', dict(code=response.code), extra=extra)
    data |= self.server.resolver.report(table=self.server.table)
    self.server.reports.append(dict(data))

def addanswers(reply: Message, response: Response) -> None:
  reply.answer.extend(map(strtorrset, response.rrset))
  reply.additional.extend(map(strtorrset, response.arset))
  reply.authority.extend(map(strtorrset, response.auset))

def strtorrset(text: str):
  raw = text.split(maxsplit=4)
  raw[1] = int(raw[1])
  return dns.rrset.from_text(*raw)