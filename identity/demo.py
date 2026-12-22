from identity.auth import (
    DevelopmentTokenStore,
    AuthenticationError
)
from identity.kill_switch import KillSwitch



def check_request(store, kill_switch, token, agent_id):

    try:
        identity = store.authenticate(token, agent_id)

    except AuthenticationError as error:
        print(f"{agent_id}: DENIED - {error}")
        return

    state = kill_switch.get_state(identity.agent_id)

    if state.is_stopped:
        print(f"{agent_id}: DENIED - {state.reason}")
        return

    print(f"{agent_id}: Identity checks passed")


def main():

    store = DevelopmentTokenStore()
    kill_switch = KillSwitch()

    token_1 = store.issue_token("agent_001", "demo-user-1")
    token_2 = store.issue_token("agent_002", "demo-user-2")

    print("\n--- Valid Identity ---")
    check_request(store, kill_switch, token_1, "agent_001")

    print("\n--- Missing Token ---")
    check_request(store, kill_switch, None, "agent_001")

    print("\n--- Invalid Token ---")
    check_request(store, kill_switch, "fake-token", "agent_001")

    print("\n--- Identity Mismatch ---")
    check_request(store, kill_switch, token_1, "agent_002")

    print("\n--- Individual Kill Switch ---")
    kill_switch.stop_agent("agent_001", "Suspicious activity")

    check_request(store, kill_switch, token_1, "agent_001")
    check_request(store, kill_switch, token_2, "agent_002")

    print("\n--- Global Kill Switch ---")
    kill_switch.stop_all("Security emergency")

    check_request(store, kill_switch, token_1, "agent_001")
    check_request(store, kill_switch, token_2, "agent_002")

    print("\n--- Resume Agents ---")
    kill_switch.resume_all()
    kill_switch.resume_agent("agent_001")

    check_request(store, kill_switch, token_1, "agent_001")
    check_request(store, kill_switch, token_2, "agent_002")


if __name__ == "__main__":
    main()