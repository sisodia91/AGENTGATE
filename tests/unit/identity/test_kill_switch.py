import pytest

from identity.kill_switch import KillSwitch


@pytest.fixture
def kill_switch():
    return KillSwitch()


def test_agent_active_by_default(kill_switch):

    assert kill_switch.get_state(
        "agent_001"
    ).is_stopped is False


def test_stop_individual_agent(kill_switch):

    kill_switch.stop_agent(
        "agent_001",
        "Suspicious activity"
    )

    state = kill_switch.get_state("agent_001")

    assert state.is_stopped is True
    assert state.reason == "Suspicious activity"

    assert kill_switch.get_state(
        "agent_002"
    ).is_stopped is False


def test_resume_agent(kill_switch):

    kill_switch.stop_agent("agent_001", "Testing")
    kill_switch.resume_agent("agent_001")

    assert kill_switch.get_state(
        "agent_001"
    ).is_stopped is False


def test_global_kill_switch(kill_switch):

    kill_switch.stop_all("Security emergency")

    assert kill_switch.get_state(
        "agent_001"
    ).is_stopped is True

    assert kill_switch.get_state(
        "agent_002"
    ).is_stopped is True


def test_resume_global_keeps_individual_stop(kill_switch):

    kill_switch.stop_agent("agent_001", "Individual block")
    kill_switch.stop_all("Global emergency")

    assert kill_switch.get_state(
        "agent_001"
    ).reason == "Global emergency"

    kill_switch.resume_all()

    assert kill_switch.get_state(
        "agent_001"
    ).is_stopped is True

    assert kill_switch.get_state(
        "agent_002"
    ).is_stopped is False


def test_resume_unknown_agent(kill_switch):

    kill_switch.resume_agent("unknown_agent")

    assert kill_switch.get_state(
        "unknown_agent"
    ).is_stopped is False