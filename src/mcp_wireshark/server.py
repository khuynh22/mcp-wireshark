"""MCP server entry point. Tools live in read_tools.py and write_tools.py."""

from collections.abc import Awaitable, Callable, Mapping
from typing import Protocol, cast

from jsonschema import Draft202012Validator
from mcp.server import Server
from mcp.types import CallToolRequestParams, CallToolResult, ListToolsResult, TextContent, Tool

from .read_tools import READ_HANDLERS, READ_TOOLS
from .utils import WiresharkNotFoundError, check_wireshark_installed
from .validation import (
    MAX_DURATION_SECONDS,
    MAX_PACKET_COUNT,
    validate_display_filter,
    validate_file_path,
)
from .write_tools import WRITE_HANDLERS, WRITE_TOOLS

_TOOLS = [*READ_TOOLS, *WRITE_TOOLS]
_INPUT_VALIDATORS = {
    tool.name: Draft202012Validator(
        cast(dict[str, object], tool.model_dump(by_alias=True)["inputSchema"])
    )
    for tool in _TOOLS
}


__all__ = [
    "MAX_DURATION_SECONDS",
    "MAX_PACKET_COUNT",
    "app",
    "main",
    "validate_display_filter",
    "validate_file_path",
]


async def list_tools() -> list[Tool]:
    """Return all available MCP tools, read tools first then write tools."""
    return _TOOLS.copy()


async def call_tool(name: str, arguments: Mapping[str, object]) -> list[TextContent]:
    """Route a tool call to the appropriate handler."""
    try:
        tools = check_wireshark_installed()
        if not tools["tshark"]:
            return [
                TextContent(
                    type="text",
                    text="Error: tshark not found. Please install Wireshark/tshark.",
                )
            ]

        if name in READ_HANDLERS:
            return await READ_HANDLERS[name](arguments)
        if name in WRITE_HANDLERS:
            return await WRITE_HANDLERS[name](arguments)

        return [TextContent(type="text", text=f"Unknown tool: {name}")]

    except WiresharkNotFoundError as e:
        return [TextContent(type="text", text=f"Error: {e}")]
    except Exception as e:
        return [TextContent(type="text", text=f"Error: {e}")]


async def _list_tools_v2(_context: object, _params: object) -> ListToolsResult:
    return ListToolsResult(tools=await list_tools())


async def _call_tool_v2(_context: object, params: CallToolRequestParams) -> CallToolResult:
    arguments: Mapping[str, object] = params.arguments or {}
    validator = _INPUT_VALIDATORS.get(params.name)
    if validator is not None:
        error = next(validator.iter_errors(arguments), None)
        if error is not None:
            return CallToolResult.model_validate(
                {
                    "content": [
                        TextContent(type="text", text=f"Input validation error: {error.message}")
                    ],
                    "isError": True,
                }
            )

    return CallToolResult(content=list(await call_tool(params.name, arguments)))


class _ServerV2Factory(Protocol):
    def __call__(
        self,
        name: str,
        /,
        *,
        on_list_tools: Callable[[object, object], Awaitable[ListToolsResult]],
        on_call_tool: Callable[[object, CallToolRequestParams], Awaitable[CallToolResult]],
    ) -> Server[object]: ...


def _create_app() -> Server[object]:
    register_list_tools = getattr(Server, "list_tools", None)
    register_call_tool = getattr(Server, "call_tool", None)
    if register_list_tools is not None and register_call_tool is not None:
        server: Server[object] = Server("mcp-wireshark")
        register_list_tools(server)(list_tools)
        register_call_tool(server)(call_tool)
        return server

    create_server = cast(_ServerV2Factory, Server)
    return create_server(
        "mcp-wireshark",
        on_list_tools=_list_tools_v2,
        on_call_tool=_call_tool_v2,
    )


app = _create_app()


async def main() -> None:
    """Run the MCP server over stdio."""
    from mcp.server.stdio import stdio_server

    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options(),
        )
