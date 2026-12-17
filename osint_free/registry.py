"""Tool registry: the @tool decorator registers a function and its JSON schema in one place."""
from typing import Callable

REGISTRY: dict[str, Callable] = {}
TOOLS: list[dict] = []
FINDINGS: list[dict] = []  # evidence ledger, filled by record_finding


def tool(description: str, properties: dict, required: list[str]):
    def deco(fn: Callable) -> Callable:
        REGISTRY[fn.__name__] = fn
        TOOLS.append(
            {
                "name": fn.__name__,
                "description": description,
                "input_schema": {"type": "object", "properties": properties, "required": required},
            }
        )
        return fn

    return deco
