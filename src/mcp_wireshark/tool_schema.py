from typing import Any

from mcp.types import Tool, ToolAnnotations


def create_tool(
    *,
    name: str,
    description: str,
    annotations: ToolAnnotations,
    input_schema: dict[str, Any],
) -> Tool:
    return Tool.model_validate(
        {
            "name": name,
            "description": description,
            "annotations": annotations,
            "inputSchema": input_schema,
        }
    )
