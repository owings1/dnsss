from __future__ import annotations

import logging
from typing import ClassVar
lazy import time
lazy from argparse import ArgumentParser
lazy from pathlib import Path

from .. import settings
from ..models import *
from .base import ClientServerBaseCommand, ClientServerBaseOptions


class ServerOptions(ClientServerBaseOptions):
  address: IPvAnyAddress = Field(settings.LISTEN_ADDRESS, validate_default=True)
  'Bind address, default {settings.LISTEN_ADDRESS}'
  port: Port|Path = settings.LISTEN_PORT
  'Listen port, default {settings.LISTEN_PORT}'
  workers: int = Field(default=4, gt=0)
  'Worker pool size'

  @field_validator('port', mode='after')
  @classmethod
  def _validate_abspath[T: (Port, Path)](cls, value: T) -> T:
    if isinstance(value, Path) and not value.is_absolute():
      raise ValueError(f'UDS path must be absolute')
    return value

class ServerCommand(ClientServerBaseCommand[ServerOptions]):
  options_model: ClassVar = ServerOptions
  logger: ClassVar = logging.getLogger(f'dnsss.server')
  reloadable: ClassVar = ClientServerBaseCommand.reloadable + ['srvsort']
  fileable: ClassVar = ClientServerBaseCommand.fileable + ['address', 'port']

  @classmethod
  def add_arguments(cls, parser: ArgumentParser) -> None:
    super().add_arguments(parser)
    arg = parser.add_argument
    arg('--port', '-p')
    arg('--address', '-b')
    arg('--workers', '-w')

  def setup(self) -> None:
    super().setup()
    self.quit = False
    from ..server import DualServer
    self.server = DualServer(
      address=self.opts.address,
      port=self.opts.port,
      resolver=self.resolver,
      reports=True,
      table=self.opts.table)

  def reload(self) -> None:
    super().reload()
    # Update reference after reload
    self.server.resolver = self.resolver
    self.server.table = self.opts.table

  def run(self) -> None:
    self.server.start()
    try:
      while not self.quit:
        self.loop()
    except KeyboardInterrupt:
      pass
    finally:
      self.server.shutdown()

  def loop(self) -> None:
    reports = self.server.reports
    if reports:
      # Only print the latest
      report = reports.pop()
      if self.anomaly:
        if self.anomaly.limit is not None:
          self.anomaly.limit -= 1 + len(reports)
        report.update(anomaly=self.anomaly.report())
      self.report(report)
      reports.clear()
      if self.opts.save:
        self.save()
      self.prep_anomaly()
    time.sleep(settings.SERVER_SLEEP_DELAY)
