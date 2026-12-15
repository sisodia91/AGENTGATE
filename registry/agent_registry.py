from registry.models import Agent


class AgentRegistry:

    def __init__(self):
        self.agents: dict[str, Agent] = {}

    def register_agent(self, agent: Agent):
        if agent.agent_id in self.agents:
            raise ValueError("Agent already registered")

        self.agents[agent.agent_id] = agent

    def get_agent(self, agent_id: str):
        return self.agents.get(agent_id)

    def list_agents(self):
        return list(self.agents.values())

    def deactivate_agent(self, agent_id: str):
        agent = self.get_agent(agent_id)

        if agent is None:
            return False

        agent.is_active = False
        return True

    def is_agent_active(self, agent_id: str):
        agent = self.get_agent(agent_id)

        return agent is not None and agent.is_active