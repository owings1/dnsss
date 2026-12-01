from __future__ import annotations

import functools
import logging
from logging.handlers import RotatingFileHandler, WatchedFileHandler
from typing import (TYPE_CHECKING, Any, Callable, Collection, Generator,
                    Mapping, Self, TypeVar)

import tabulate
import yaml

from . import settings

__all__ = [
  'bykey',
  'byvalue',
  'dkpathed',
  'dmerge',
  'dsorted',
  'dvsorted',
  'LiteralStr',
  'tablestr',
  'qnamematches',
  'WatchedRotatingFileHandler']

K = TypeVar('K')
T = TypeVar('T')

def bykey(item: tuple[T, Any]) -> T:
  "Item key sort"
  return item[0]

def byvalue(item: tuple[Any, T]) -> T:
  "Item value sort"
  return item[1]

def dkpathed(mapping: Mapping[str, Any], *, separator: str = '.', path: list[str]|None = None) -> dict[str, Any]:
  "Flatten a mapping by recursively joining keys with separator"
  path = path or []
  pathed = {}
  for key, value in mapping.items():
    kpath = path + [key]
    if isinstance(value, Mapping):
      pathed.update(dkpathed(value, separator=separator, path=kpath))
    else:
      pathed[separator.join(kpath)] = value
  return pathed

def dsorted(mapping: Mapping[K, T], key: Callable[[tuple[K, T]], Any] = bykey, reverse: bool = False) -> dict[K, T]:
  "Return a sorted mapping"
  return dict(sorted(mapping.items(), key=key, reverse=reverse))

def dvsorted(mapping: Mapping[K, T], reverse: bool = False) -> dict[K, T]:
  "Return a sorted mapping by value"
  return dsorted(mapping, key=byvalue, reverse=reverse)

def tablestr(*args, **kw) -> LiteralStr:
  "Block literal table string for YAML"
  kw.setdefault('floatfmt', settings.YAML_FLOAT_FMT)
  return LiteralStr(tabulate.tabulate(*args, **kw))

def dmerge(a: dict, b: dict):
  for k, v in b.items():
    if k in a and isinstance(a[k], dict) and isinstance(v, dict):
      dmerge(a[k], v)
    else:
      a[k] = v
  return a

def qnamematches(qname: str, domains: Collection[str]) -> Generator[str]:
  if qname in domains:
    yield qname
  idx = qname.find('.')
  while idx != -1:
    candidate = qname[idx + 1:]
    if candidate in domains:
      yield candidate
    idx = qname.find('.', idx + 1)

class WatchedRotatingFileHandler(RotatingFileHandler, WatchedFileHandler):
  "Rotating file handler with re-open functionality"

  if not TYPE_CHECKING:
    @functools.wraps(RotatingFileHandler.__init__, ['__doc__', '__annotations__', '__type_params__'])
    def __init__(self, *args, **kw) -> None:
      super().__init__(*args, **kw)
      self.dev, self.ino = -1, -1
      self._statstream()

  def emit(self, record: logging.LogRecord) -> None:
    self.reopenIfNeeded()
    super().emit(record)

class LiteralStr(str):
  "Force a string to be represented as a block literal by YAML"
  __slots__ = ()

  @classmethod
  def representer(cls, dumper: yaml.Dumper, data: Self) -> yaml.ScalarNode:
    return dumper.represent_scalar('tag:yaml.org,2002:str', data, style='|')

yaml.add_representer(LiteralStr, LiteralStr.representer)
yaml.add_representer(
  float,
  lambda dumper, data: (
    dumper.represent_float(float(f'{data:{settings.YAML_FLOAT_FMT}}'))))