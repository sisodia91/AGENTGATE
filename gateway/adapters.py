"""Two local transports for the same pair of development fixtures."""
from datetime import timedelta

import anyio
import httpx
from fastapi import FastAPI
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session


def read_file(file_path: str) -> str:
    if file_path != "demo/readme.txt":
        raise ValueError("Unknown fixture")
    return "AgentGate sample file."


def send_email(recipient: str, subject: str, body: str) -> str:
    return "Simulated email accepted. No message was sent."


async def call_mock_mcp(name: str, arguments: dict) -> str:
    server = FastMCP("AgentGate fixtures")
    server.tool()(read_file)
    server.tool()(send_email)
    async with create_connected_server_and_client_session(
        server, read_timeout_seconds=timedelta(seconds=5)
    ) as client:
        reply = await client.call_tool(name, arguments)
        if reply.isError or not reply.content or reply.content[0].type != "text":
            raise RuntimeError("Mock MCP tool returned an error")
        return reply.content[0].text


fixture_api = FastAPI()


@fixture_api.post("/read_file")
def http_read(payload: dict):
    return {"output": read_file(**payload)}


@fixture_api.post("/send_email")
def http_email(payload: dict):
    return {"output": send_email(**payload)}


async def call_mock_http(name: str, arguments: dict) -> str:
    transport = httpx.ASGITransport(app=fixture_api)
    async with httpx.AsyncClient(transport=transport, base_url="http://fixture") as client:
        response = await client.post("/" + name, json=arguments)
        return response.raise_for_status().json()["output"]


def simulation_adapter(transport):
    adapters = {"mcp": call_mock_mcp, "http": call_mock_http}
    if transport not in adapters:
        raise ValueError("AGENTGATE_TOOL_TRANSPORT must be mcp or http")
    return adapters[transport]


def simulate_tool(name, arguments, transport="mcp"):
    return anyio.run(simulation_adapter(transport), name, arguments)
