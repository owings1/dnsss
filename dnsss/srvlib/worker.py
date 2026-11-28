from __future__ import annotations

import enum
import logging
from threading import Barrier, BrokenBarrierError, Lock, Thread
from typing import Any, Callable, Final, NamedTuple, Protocol
lazy from queue import Queue, ShutDown

from .errors import observe_ecode
from .lifecycle import DefaultSupervisor, DefaultSupervisorDelegateMixin

__all__ = (
  'Queueish',
  'TaskResult',
  'Worker',
  'WorkerPool',
  'WorkerTask')

logger: Final = logging.getLogger(__name__)

type WorkerQueue = Queue[WorkerTask]

class TaskResult[T: enum.IntEnum](NamedTuple):
  code: T
  exc: Exception|None = None
  loglevel: int|None = None

class WorkerTask(Protocol):
  def run(self) -> TaskResult[enum.IntEnum]: ...

class Queueish(Protocol):
  def put_nowait(self, item: Any) -> None: ...

class JobCode(enum.IntEnum):
  "Generic worker task result code"
  SUCCESS = 0
  ERROR = 1

class Worker(Thread):
  def __init__(
    self,
    queue: WorkerQueue,
    barrier: Barrier|None = None,
    on_busy: Callable[[int], None] | None = None,
    *,
    name: str|None = None,
  ) -> None:
    super().__init__(target=self.loop, name=name)
    self.queue = queue
    self.barrier = barrier
    self.on_busy = on_busy
    self.daemon = True

  def loop(self) -> None:
    logger.debug(f'{self.name} starting')
    try:
      while True:
        task = self.queue.get()
        if self.on_busy is not None:
          self.on_busy(1)
        try:
          result = task.run()
          observe_ecode(JobCode.SUCCESS)
          observe_ecode(result.code)
          if result.code > 0:
            loglevel = result.loglevel if result.loglevel is not None else logging.WARNING
            if loglevel:
              msg = f'{result.code.name} {task}'
              if result.exc:
                if result.exc.__cause__:
                  msg = f'{msg} (cause: {result.exc.__cause__!r})'
                else:
                  msg = f'{msg}: {result.exc!r}'
              logger.log(loglevel, msg)
        except:
          logger.exception(f'Unhandled error processing {task}')
          observe_ecode(JobCode.ERROR)
        finally:
          if self.on_busy is not None:
            self.on_busy(-1)
          self.queue.task_done()
    except ShutDown:
      logger.debug('ShutDown was raised')
    finally:
      logger.debug(f'{self.name} exiting')
      if self.barrier is not None:
        try:
          # Arrive at the barrier. Blocks until all workers land here.
          self.barrier.wait()
        except BrokenBarrierError:
          # Handles cases where a hard shutdown tore down the pool prematurely
          pass

class WorkerPool(DefaultSupervisorDelegateMixin):
  __slots__ = (
    'name', 'pool_size', 'queue_size', 'queue', 'workers', 'gracecheck_timeout',
    'death_barrier', '_busy_lock', '_busy_count', 'supervisor')

  def __init__(
    self,
    *,
    name: str|None = None,
    pool_size: int = 1,
    queue_size: int = 0,
    gracecheck_timeout: float = 2.0,
    drain_deadline: float|None = None,
    shutdown_timeout: float|None = None,
  ) -> None:
    self.queue: WorkerQueue|None = None
    self.workers: list[Worker] = []
    self.queue_size = queue_size
    self.pool_size = pool_size
    self.name = name or f'Pool-{id(self)}'
    self.gracecheck_timeout = gracecheck_timeout
    self.death_barrier: Barrier|None = None
    self._busy_lock = Lock()
    self._busy_count = 0
    self.supervisor = self.Supervisor(
      pool=self,
      drain_deadline=drain_deadline,
      shutdown_timeout=shutdown_timeout)

  @property
  def shutdown_timeout(self) -> float:
    return self.supervisor.shutdown_timeout

  @property
  def qsize(self) -> int:
    if (queue := self.queue) is not None:
      return queue.qsize()
    return 0

  @property
  def busy_workers(self) -> int:
    with self._busy_lock:
      return self._busy_count

  def put_nowait(self, task: WorkerTask) -> None:
    if (queue := self.queue) is None:
      raise ShutDown(f'Queue not available, pool is {self.state.name}')
    queue.put_nowait(task)

  def _create_queue(self) -> None:
    self.queue = Queue(maxsize=self.queue_size)

  def _create_workers(self) -> None:
    def adjust_busy(delta: int) -> None:
      with self._busy_lock:
        self._busy_count += delta
    self.death_barrier = Barrier(parties=self.pool_size + 1)
    self.workers[:] = [
      Worker(
        queue=self.queue,
        barrier=self.death_barrier,
        on_busy=adjust_busy,
        name=f'{self.name}-Worker-{i}')
      for i in range(self.pool_size)]

  def _start_workers(self) -> None:
    for worker in self.workers:
      worker.start()

  def _drain_queue(self) -> None:
    if self.queue is not None and not self.queue.is_shutdown:
      self.queue.shutdown()

  def _check_drained(self) -> None:
    """
    Periodically checks queue depth. If the queue is empty, blocks on the 
    death barrier waiting for the final worker thread to drop.
    """
    if self.queue is not None and self.queue.qsize():
      if self.fsm.wait(timeout=self.gracecheck_timeout):
        # Woken up early by an external event (e.g. TRIGGER_STOP). Return immediately.
        return
      if size := self.queue.qsize():
        logger.debug(f'{size} objects still in the queue')
        self.fsm.emit(self.fsm.Event.CONTINUEGRACE)
        return
    if self.death_barrier is not None:
      logger.debug(f'Soft Drain [{self.name}]: Queue empty. Waiting on worker threads boundary.')
      try:
        # The manager thread enters its open slot. If all workers are already dead, 
        # this instantly trips the barrier and fires _on_all_workers_dead()!
        self.death_barrier.wait(timeout=self.shutdown_timeout)
        logger.info(f'Soft Drain [{self.name}]: All worker threads exited cleanly.')
      except BrokenBarrierError:
        # Fallback in case an external TRIGGER_STOP aborted the wait block
        logger.warning(f'Soft Drain [{self.name}]: Barrier timed out or aborted waiting for workers.')
        pass
    
  def _stop_workers(self) -> None:
    if self.death_barrier is not None:
      self.death_barrier.abort()
    for worker in self.workers:
      if worker.is_alive():
        worker.join(timeout=self.shutdown_timeout)

  def _shutdown_queue(self) -> None:
    if self.queue is not None:
      self.queue.shutdown(immediate=True)

  def _clear_workers(self) -> None:
    self.workers.clear()
    if self.death_barrier is not None:
      self.death_barrier.reset()

  class Supervisor(DefaultSupervisor):
    def __init__(self, pool: WorkerPool, **kw) -> None:
      State = self.State
      actions = {
        State.STARTING: [
          pool._create_queue,
          pool._create_workers,
          pool._start_workers,
        ],
        State.DRAINING: [
          pool._drain_queue,
        ],
        State.GRACEPERIOD: [
          pool._check_drained,
        ],
        State.STOPPING: [
          pool._stop_workers,
          pool._shutdown_queue,
          pool._clear_workers,
        ],
      }
      fsm = self.FSM(name=pool.name, actions=actions)
      super().__init__(fsm=fsm, **kw)
