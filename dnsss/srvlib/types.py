from __future__ import annotations

from typing import TYPE_CHECKING, Annotated, Callable, Iterable, Iterator
lazy import socket

lazy from pydantic import Field

if TYPE_CHECKING:
  from _typeshed import ReadableBuffer
else:
  from collections.abc import Buffer as ReadableBuffer

type Chunked[T] = list[T]|tuple[T, ...]|Iterator[T]
type Sendable = ReadableBuffer|Chunked[ReadableBuffer]
type Socket = socket.socket
type BcastMsg = tuple[ReadableBuffer, Iterable[WireAddr]]
type Callback = Callable[[], None]
type WirePort = Annotated[int, Field(ge=0, lt=0x10000)]
type WireAddr = tuple[str, WirePort]

__all__ = (
  'BcastMsg',
  'Callback',
  'Chunked',
  'ReadableBuffer',
  'Sendable',
  'Socket',
  'WireAddr',
  'WirePort',
)