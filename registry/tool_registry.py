from registry.models import Tool


class ToolRegistry:

    def __init__(self):
        self.tools: dict[str, Tool] = {}

    def register_tool(self, tool: Tool):
        if tool.tool_name in self.tools:
            raise ValueError("Tool already registered")

        self.tools[tool.tool_name] = tool

    def get_tool(self, tool_name: str):
        return self.tools.get(tool_name)

    def list_tools(self):
        return list(self.tools.values())

    def deactivate_tool(self, tool_name: str):
        tool = self.get_tool(tool_name)

        if tool is None:
            return False

        tool.is_active = False
        return True

    def is_tool_active(self, tool_name: str):
        tool = self.get_tool(tool_name)

        return tool is not None and tool.is_active