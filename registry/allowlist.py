import json
from pathlib import Path

from registry.models import MCPServer


class MCPAllowlist:

    def __init__(self):
        self.servers: dict[str, MCPServer] = {}
        self.load_allowlist()

    def load_allowlist(self):
        file_path = Path(__file__).with_name("allowlist.json")

        with open(file_path, "r", encoding="utf-8") as file:
            data = json.load(file)

        servers = {}

        for server_data in data["servers"]:
            server = MCPServer(**server_data)

            if server.server_id in servers:
                raise ValueError("Duplicate MCP server ID")

            servers[server.server_id] = server

        self.servers = servers

    def get_server(self, server_id: str):
        return self.servers.get(server_id)

    def list_servers(self):
        return list(self.servers.values())

    def is_server_allowed(self, server_id: str, endpoint: str):
        server = self.get_server(server_id)

        if server is None:
            return False

        return server.is_active and server.endpoint == endpoint