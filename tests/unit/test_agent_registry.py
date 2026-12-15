import pytest

from registry.models import Agent
from registry.agent_registry import AgentRegistry


def test_register_agent():
    registry = AgentRegistry()

    agent = Agent(
        agent_id="agent_001",
        name="Email Assistant"
    )

    registry.register_agent(agent)

    assert registry.get_agent("agent_001") == agent


def test_unknown_agent():
    registry = AgentRegistry()

    assert registry.get_agent("agent_999") is None


def test_active_agent():
    registry = AgentRegistry()

    agent = Agent(
        agent_id="agent_001",
        name="Email Assistant"
    )

    registry.register_agent(agent)

    assert registry.is_agent_active("agent_001") is True


def test_deactivate_agent():
    registry = AgentRegistry()

    agent = Agent(
        agent_id="agent_001",
        name="Email Assistant"
    )

    registry.register_agent(agent)
    registry.deactivate_agent("agent_001")

    assert registry.is_agent_active("agent_001") is False


def test_duplicate_agent():
    registry = AgentRegistry()

    agent = Agent(
        agent_id="agent_001",
        name="Email Assistant"
    )

    registry.register_agent(agent)

    with pytest.raises(ValueError):
        registry.register_agent(agent)


def test_list_agents():
    registry = AgentRegistry()

    registry.register_agent(
        Agent(agent_id="agent_001", name="Email Assistant")
    )

    registry.register_agent(
        Agent(agent_id="agent_002", name="File Assistant")
    )

    assert len(registry.list_agents()) == 2


def test_unknown_agent_is_inactive():
    registry = AgentRegistry()

    assert registry.is_agent_active("agent_999") is False