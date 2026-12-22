from dataclasses import dataclass
from threading import RLock


@dataclass(frozen=True)
class StopState:

    is_stopped: bool
    reason: str = ""


class KillSwitch:

    def __init__(self):

        self._global_stop: StopState | None = None
        self._stopped_agents: dict[str, StopState] = {}
        self._lock = RLock()

    def stop_agent(self, agent_id: str, reason: str):

        with self._lock:
            self._stopped_agents[agent_id] = StopState(
                is_stopped=True,
                reason=reason
            )

    def resume_agent(self, agent_id: str):

        with self._lock:
            self._stopped_agents.pop(agent_id, None)

    def stop_all(self, reason: str):

        with self._lock:
            self._global_stop = StopState(
                is_stopped=True,
                reason=reason
            )

    def resume_all(self):

        with self._lock:
            self._global_stop = None

    def get_state(self, agent_id: str) -> StopState:

        with self._lock:

            if self._global_stop is not None:
                return self._global_stop

            return self._stopped_agents.get(
                agent_id,
                StopState(is_stopped=False)
            )