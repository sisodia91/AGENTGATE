import pytest

from registry.models import Tool
from registry.tool_registry import ToolRegistry


def test_register_tool():
    registry = ToolRegistry()

    tool = Tool(
        tool_name="send_email",
        server_id="email_server"
    )

    registry.register_tool(tool)

    assert registry.get_tool("send_email") == tool


def test_unknown_tool():
    registry = ToolRegistry()

    assert registry.get_tool("unknown_tool") is None


def test_active_tool():
    registry = ToolRegistry()

    tool = Tool(
        tool_name="send_email",
        server_id="email_server"
    )

    registry.register_tool(tool)

    assert registry.is_tool_active("send_email") is True


def test_deactivate_tool():
    registry = ToolRegistry()

    tool = Tool(
        tool_name="send_email",
        server_id="email_server"
    )

    registry.register_tool(tool)
    registry.deactivate_tool("send_email")

    assert registry.is_tool_active("send_email") is False


def test_duplicate_tool():
    registry = ToolRegistry()

    tool = Tool(
        tool_name="send_email",
        server_id="email_server"
    )

    registry.register_tool(tool)

    with pytest.raises(ValueError):
        registry.register_tool(tool)


def test_list_tools():
    registry = ToolRegistry()

    registry.register_tool(
        Tool(
            tool_name="send_email",
            server_id="email_server"
        )
    )

    registry.register_tool(
        Tool(
            tool_name="read_file",
            server_id="file_server"
        )
    )

    assert len(registry.list_tools()) == 2


def test_unknown_tool_is_inactive():
    registry = ToolRegistry()

    assert registry.is_tool_active("unknown_tool") is False