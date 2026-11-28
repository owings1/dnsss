from __future__ import annotations

import enum
import logging
from typing import (TYPE_CHECKING, Any, Collection, Final, Mapping, NamedTuple,
                    Sequence)
lazy import signal
lazy import threading

if TYPE_CHECKING:
  from .types import Callback

__all__ = (
  'ComponentSupervisor',
  'DefaultFSM',
  'DefaultSupervisor',
  'DefaultSupervisorDelegateMixin',
  'FSMachine',
  'LifeEvents',
  'Matrix',
  'Transition')

logger: Final = logging.getLogger(__name__)

class LifeEvents(NamedTuple):
  reload: enum.IntEnum|None = None
  restart: enum.IntEnum|None = None
  drain: enum.IntEnum|None = None
  stop: enum.IntEnum|None = None

class ComponentSupervisor:
  life_events: LifeEvents = LifeEvents()
  "FSM events corresponding to supervisor methods"
  termini: enum.IntEnum|Collection[enum.IntEnum]|None = None
  "Terminal state(s), for a re-entrant matrix"
  termmask: int = 0
  "Bit mask of terminal states"
  name: str = 'Supervisor'
  drain_deadline: float = 2.0
  shutdown_timeout: float = 2.0
  def __init__(
    self,
    fsm: FSMachine[enum.IntEnum, enum.IntEnum],
    life_events: LifeEvents|None = None,
    shutdown_timeout: float|None = None,
    drain_deadline: float|None = None,
    termini: enum.IntEnum|Collection[enum.IntEnum]|None = None,
    signals: dict[int, Callback]|None = None,
  ) -> None:
    self.fsm = fsm
    self.name = f'{fsm.name}-Supervisor'
    self.signals = {}
    if shutdown_timeout is not None:
      self.shutdown_timeout = shutdown_timeout
    if drain_deadline is not None:
      self.drain_deadline = drain_deadline
    if life_events is not None:
      self.life_events = life_events
    if termini is not None:
      self.termini = termini
    if self.termini is not None:
      if isinstance(self.termini, int):
        self.termini = (self.termini,)
      for state in self.termini:
        self.termmask |= (1 << state)
    self.thread: threading.Thread|None = None
    self._lock = threading.Lock()
    if signals:
      for signum, callback in signals.items():
        self.handle_signal(signum, callback)

  def start(self) -> bool:
    with self._lock:
      if self.thread and self.thread.is_alive():
        logger.debug(f'Supervisor [{self.name}]: Component thread execution already active')
        return True
      # If the FSM was previously terminated, try to kick it back into action
      if self.fsm.terminated:
        logger.debug(f'Supervisor [{self.name}] clearing terminated flag for re-entry')
        self.fsm.clear_terminated()
        # Emit the start event. If the matrix allows moving out of the terminal state,
        # emit() returns True and clears the TERMINATED flag internally automatically.
        if not self.fsm.emit(self.fsm.Event.start):
          logger.error(f'{self.fsm.name}-Supervisor: FSM rejected the boot event from a stopped state')
          return False
    self.thread = threading.Thread(
      target=self.loop,
      name=self.name)
    self.thread.start()
    return True

  def reload(self) -> bool:
    if (event := self.life_events.reload) is not None:
      return self.fsm.emit(event)
    logger.debug(f'Supervisor [{self.name}]: reload event not defined')
    return False

  def restart(self) -> bool:
    if (event := self.life_events.restart) is not None:
      return self.fsm.emit(event)
    logger.debug(f'Supervisor [{self.name}]: restart event not defined, calling stop/start')
    return self.stop() and self.start()

  def drain(self) -> bool:
    if (event := self.life_events.drain) is not None:
      return self.fsm.emit(event)
    logger.debug(f'Supervisor [{self.name}]: drain event not defined')
    return False

  def stop(self) -> bool:
    if (drainevent := self.life_events.drain) is not None:
      # Only join on drain_deadline if a drain event is defined.
      self.fsm.emit(drainevent)
      if self.thread and self.thread.is_alive():
        self.thread.join(timeout=self.drain_deadline)
    if self.thread and self.thread.is_alive():
      event = self.life_events.stop
      if event is not None:
        logger.debug(f'Supervisor [{self.name}]: Emitting terminal event trigger: {event.name}')
        self.fsm.emit(event)
      else:
        logger.warning(f'Supervisor [{self.name}]: stop event not defined, force terminating')
        self.fsm.force_terminate()
      self.thread.join(timeout=self.shutdown_timeout)
    # Corner case: a dead thread that didn't terminate
    if not self.fsm.terminated:
      logger.warning(f'Supervisor [{self.name}]: FSM did not terminate cleanly, Force terminating')
      self.fsm.force_terminate()
    logger.info(f'Supervisor [{self.name}]: Managed thread context terminated cleanly')
    return True

  def loop(self) -> None:
    while not self.fsm.terminated:
      if (self.termmask & (1 << self.fsm.state)):
        logger.info(f'Supervisor [{self.name}]: Forcing termination for state:{self.fsm.state.name}')
        self.fsm.force_terminate()
        break
      self.fsm.tick()
      self.fsm.wait()
      self.fsm.tick()

  def status(self) -> tuple[enum.IntEnum, MachineFlag]:
    return self.fsm.state, self.fsm.flag

  def attach_signal(self, signum: int, callback: Callback) -> None:
    self.signals[signum] = callback
    signal.signal(signum, self.handle_signal)

  def handle_signal(self, signum: int, frame: Any) -> bool:
    if callback := self.signals.get(signum):
      logger.info(
        f'Received OS signal: '
        f'{signal.Signals(signum).name} [{self.name}]')
      callback()
      return True
    return False

class Transition[S: enum.IntEnum](NamedTuple):
  next_state: S

type Callbacks = Sequence[Callback]
type Actions[S: enum.IntEnum] = Mapping[S, Callbacks|None]|Sequence[Callbacks|None]
type Matrix[S: enum.IntEnum, E: enum.IntEnum] = Mapping[tuple[S, E], Transition[S]]

class MachineFlag(enum.IntFlag):
  NONE = 0
  STARTED = 1
  TERMINATED = 2

class StateMasks(NamedTuple):
  live: int
  "States with matrix transitions (non-terminal)"
  success: int
  "States with (state, success_event) in matrix"

class FSMachine[S: enum.IntEnum, E: enum.IntEnum]:
  "A generic, data-driven Finite State Machine (FSM)"

  class State(enum.IntEnum):
    initial = 0
    'Required name or alias. Can be any value.'

  class Event(enum.IntEnum):
    start = 0
    'Required name or alias. Can be any value.'
    success = 4
    'Required name or alias. Can be any value.'
    failure = 5
    'Required name or alias. Can be any value.'

  name: str|None = None
  matrix: Matrix[S, E] = frozendict()

  def __init__(
    self,
    name: str|None = None,
    actions: Actions|None = None,
    matrix: Matrix[S, E]|None = None,
  ) -> None:
    if matrix is not None:
      self.matrix = matrix
    self.name = name or self.name or f'{type(self).__name__}-{hex(id(self))[:8]}'
    self._state = self.State.initial
    self._flag = MachineFlag.NONE
    self._lock = threading.RLock()
    self._event = threading.Event()
    self.actions = [None] * (max(self.State) + 1)
    if actions:
      if isinstance(actions, Mapping):
        it = actions.items()
      else:
        it = enumerate(actions)
      for state, callbacks in it:
        if callbacks is not None:
          self.actions[self.State(state)] = tuple(callbacks)
    self.actions: tuple[Callbacks|None, ...] = tuple(self.actions)
    self.rebuild_masks()

  @property
  def flag(self) -> MachineFlag:
    return self._flag

  @property
  def state(self) -> S:
    return self._state

  @property
  def started(self) -> bool:
    return MachineFlag.STARTED in self._flag

  @property
  def terminated(self) -> bool:
    return MachineFlag.TERMINATED in self._flag

  def clear_terminated(self) -> None:
    with self._lock:
      self._flag &= ~MachineFlag.TERMINATED

  def force_terminate(self) -> None:
    with self._lock:
      self._flag |= MachineFlag.TERMINATED

  def rebuild_masks(self) -> None:
    live, success = 0, 0
    for state, event in self.matrix:
      statebit = (1 << state)
      live |= statebit
      if event == self.Event.success:
        success |= statebit
    self.masks = StateMasks(live, success)

  def emit(self, event: E) -> bool:
    event = self.Event(event)
    with self._lock:
      try:
        transition = self.matrix[self._state, event]
      except KeyError:
        logger.debug(
          f'Ignored invalid event trigger: {event.name} '
          f'in state {self._state.name} [{self.name}]')
        return False
      msg = f'{transition.next_state.name} {self.name}'
      if event is not self.Event.success:
        emsg = event.name
        if event is self.Event.failure:
          emsg = f'{self._state.name}.{emsg}'
        msg = f'{msg} ({emsg})'
      logger.info(msg)
      self._state = transition.next_state
      self._flag |= MachineFlag.STARTED
      self._event.set()
      return True

  def wait(self, timeout: float|None = None) -> bool:
    return self._event.wait(timeout=timeout)

  def tick(self) -> bool:
    if self.terminated:
      return False

    # First tick
    with self._lock:
      started = self.started
      if not started:
        self._flag |= MachineFlag.STARTED
    if not started:
      self.emit(self.Event.start)
      return True

    # Check for event
    with self._lock:
      current_state = self._state
      if hasevent := self._event.is_set():
        self._event.clear()

    # No event (stable)
    if not hasevent:
      if not (self.masks.live & (1 << current_state)):
        # Terminate
        with self._lock:
          self._flag |= MachineFlag.TERMINATED
        return True
      # No change
      return False

    # Event - state changed

    # Check for actions to run
    if callbacks := self.actions[current_state]:
      # There are actions to run.
      try:
        for callback in callbacks:
          callback()
      except:
        # There was an error running the actions. Emit a failure event.
        logger.exception(
          f'FSM [{self.name}] Error processing callbacks in {current_state.name}')
        self.emit(self.Event.failure)
        return True

    # The actions, if any, succeeded. Check if we should emit the success event.
    if (self.masks.success & (1 << current_state)):
      self.emit(self.Event.success)
      return True
      # Otherwise there is no event to emit, so we are in a stable state.

    # If this transition landed us on a terminal state, set the flag
    # immediately so we don't double-trigger it on the next loop.
    with self._lock:
      if not (self.masks.live & (1 << self._state)):
        self._flag |= MachineFlag.TERMINATED

    return True

class DefaultFSM(FSMachine['DefaultFSM.State', 'DefaultFSM.Event']):
  class State(enum.IntEnum):
    INIT = 0
    STARTING = 1
    RUNNING = 2
    DRAINING = 3
    GRACEPERIOD = 4
    STOPPING = 5
    STOPPED = 6
    # Required alias for engine
    initial = INIT

  class Event(enum.IntEnum):
    TRIGGER_START = 0
    TRIGGER_DRAIN = 1
    CONTINUEGRACE = 2
    TRIGGER_STOP = 3
    ON_SUCCESS = 4
    ON_FAILURE = 5
    # Required aliases for engine
    start = TRIGGER_START
    success = ON_SUCCESS
    failure = ON_FAILURE

  matrix: Final[Matrix[State, Event]] = frozendict(
  {(c, e): Transition(n) for c, e, n in [
    (State.INIT,         Event.TRIGGER_START,   State.STARTING),
    (State.STARTING,     Event.ON_SUCCESS,      State.RUNNING),
    (State.STARTING,     Event.ON_FAILURE,      State.STOPPING),

    (State.RUNNING,      Event.TRIGGER_DRAIN,   State.DRAINING),
    (State.RUNNING,      Event.TRIGGER_STOP,    State.STOPPING),

    (State.DRAINING,     Event.ON_SUCCESS,      State.GRACEPERIOD),
    (State.DRAINING,     Event.TRIGGER_STOP,    State.STOPPING),
    (State.DRAINING,     Event.ON_FAILURE,      State.STOPPING),

    (State.GRACEPERIOD,  Event.TRIGGER_STOP,    State.STOPPING),
    (State.GRACEPERIOD,  Event.CONTINUEGRACE,   State.GRACEPERIOD),
    (State.GRACEPERIOD,  Event.ON_FAILURE,      State.STOPPING),
    (State.GRACEPERIOD,  Event.ON_SUCCESS,      State.STOPPING),

    (State.STOPPING,     Event.ON_SUCCESS,      State.STOPPED),
    (State.STOPPING,     Event.ON_FAILURE,      State.STOPPED),

    (State.STOPPED,      Event.TRIGGER_START,   State.STARTING),
  ]})

class DefaultSupervisor(ComponentSupervisor):
  FSM: type[DefaultFSM] = DefaultFSM
  Event: type[DefaultFSM.Event] = DefaultFSM.Event
  State: type[DefaultFSM.State] = DefaultFSM.State
  fsm: DefaultFSM
  life_events = LifeEvents(
    drain=Event.TRIGGER_DRAIN,
    stop=Event.TRIGGER_STOP)
  termini = State.STOPPED

class DefaultSupervisorDelegateMixin:
  supervisor: DefaultSupervisor
  __slots__ = ()

  @property
  def fsm(self) -> DefaultFSM:
    return self.supervisor.fsm

  @property
  def state(self) -> DefaultFSM.State:
    return self.fsm.state

  def start(self) -> bool:
    return self.supervisor.start()

  def restart(self) -> bool:
    return self.supervisor.restart()

  def drain(self) -> bool:
    return self.supervisor.drain()

  def stop(self) -> bool:
    return self.supervisor.stop()