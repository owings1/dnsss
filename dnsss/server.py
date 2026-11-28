from __future__ import annotations

import logging
from typing import ClassVar
lazy import json
lazy from collections import deque
lazy from threading import Semaphore

lazy from dns.flags import Flag
lazy from dnslib import (CLASS, EDNS0, QTYPE, RR, DNSBuffer, DNSHeader,
                         DNSRecord)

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
        dispatcher=Dispatcher(server=self),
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

  def report(self, handler: Handler) -> None:
    if not (rep := handler.response):
      return
    data = dict(
      peer=handler.req.addr[0],
      proto=type(handler.req).__name__.removesuffix('Request'),
      query=rep.report())
    extra = data|dict(ername='')|data['query']|rep.q.report()|dict(
      id=handler.reply.header.id,
      tag=rep.tag,
      rrjson=json.dumps(rep.rrset),
      arjson=json.dumps(rep.arset),
      aujson=json.dumps(rep.auset))
    replog.info('%(code)s', dict(code=rep.code), extra=extra)
    data |= self.resolver.report(table=self.table)
    self.reports.append(dict(data))

class Dispatcher:
  REQFLAGS: ClassVar = W_NONE
  REPFLAGS: ClassVar = W_NONE

  def __init__(self, *, server: DualServer):
    self.server = server

  def dispatch(self, req: WireRequest, rep: WireResponse) -> None:
    handler = Handler(req, rep, resolver=self.server.resolver)
    handler.handle()
    self.server.report(handler)

class Handler:
  edns0: EDNS0|None = settings.EDNS_BUFSIZE and EDNS0(udp_len=settings.EDNS_BUFSIZE) or None

  def __init__(self, req: WireRequest, rep: WireResponse, *, resolver: ResolverType):
    self.req = req
    self.rep = rep
    self.resolver = resolver
    self.response: Response|None = None
    # This buffer is just to track the message size, and is not actually sent.
    self.rbuf = DNSBuffer()

  def handle(self) -> None:
    request = DNSRecord.parse(self.req.data())
    reply = self.resolve(request)
    self.rep.send(reply.pack())

  def resolve(self, request: DNSRecord) -> DNSRecord:
    header = DNSHeader(id=request.header.id, qr=1, rd=request.header.rd)
    self.reply = reply = DNSRecord(header=header, q=request.q)
    header.pack(self.rbuf)
    request.q.pack(self.rbuf)
    if self.edns0:
      reply.add_ar(self.edns0)
      self.edns0.pack(self.rbuf)
    try:
      q = Question(
        qname=str(request.q.qname),
        rdtype=QTYPE[request.q.qtype],
        rdclass=CLASS[request.q.qclass],
        flags=0x100 * bool(header.rd))
      self.response = rep = self.resolver.query(q)
      rep.id = header.id
      code = rep.code
      flag = Flag(rep.flags)
      header.ra = Flag.RA in flag
      header.ad = Flag.AD in flag
      header.cd = Flag.CD in flag
      header.aa = Flag.AA in flag
      header.tc = Flag.TC in flag
      if code is code.NOERROR:
        if q.rdtype is RdType.SVCB:
          code = code.NOTIMP
        else:
          self.addanswers()
      elif code is code.NXDOMAIN:
        self.addanswers()
    except:
      logger.exception(f'{request=} response={self.response}')
      code = Rcode.SERVFAIL
    reply.header.rcode = int(code)
    return reply

  def addanswers(self) -> None:
    """
    Add the staged records to the reply. When the reply buffer has reached
    the max size, set the truncate flag (tc), and stop adding answers.
    """
    rep = self.response
    maxlen = self.rep.MAXSIZE - len(rep.q.qname)
    reply = self.reply
    rrset = [RR.fromZone(rstr)[0] for rstr in rep.rrset]
    arset = [RR.fromZone(rstr)[0] for rstr in rep.arset]
    auset = [RR.fromZone(rstr)[0] for rstr in rep.auset]
    rsetfuncs = (
      # The answer rrset
      (rrset, reply.add_answer),
      # The additional records section
      (arset, reply.add_ar),
      # The authority section
      (auset, reply.add_auth))
    buf = self.rbuf
    for rset, add in rsetfuncs:
      for rr in rset:
        rr.pack(buf)
        if len(buf.data) > maxlen:
          logger.debug(f'Truncating size={len(buf.data)}')
          reply.header.tc = True
          return
        add(rr)
