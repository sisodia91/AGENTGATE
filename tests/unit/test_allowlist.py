import pytest

from registry.allowlist import MCPAllowlist


@pytest.fixture
def allowlist():
    return MCPAllowlist()


def test_trusted_email_server(allowlist):
    assert allowlist.is_server_allowed(
        "email_server",
        "https://email.example/mcp"
    ) is True


def test_trusted_file_server(allowlist):
    assert allowlist.is_server_allowed(
        "file_server",
        "https://files.example/mcp"
    ) is True


def test_disabled_server(allowlist):
    assert allowlist.is_server_allowed(
        "database_server",
        "https://database.example/mcp"
    ) is False


def test_unknown_server(allowlist):
    assert allowlist.is_server_allowed(
        "unknown_server",
        "https://unknown.example/mcp"
    ) is False


def test_fake_endpoint(allowlist):
    assert allowlist.is_server_allowed(
        "email_server",
        "https://untrusted.example/mcp"
    ) is False


def test_empty_endpoint(allowlist):
    assert allowlist.is_server_allowed(
        "email_server",
        ""
    ) is False


def test_get_server(allowlist):
    server = allowlist.get_server("email_server")

    assert server is not None
    assert server.server_id == "email_server"
    assert server.is_active is True


def test_get_unknown_server(allowlist):
    assert allowlist.get_server("unknown_server") is None


def test_list_servers(allowlist):
    assert len(allowlist.list_servers()) == 3