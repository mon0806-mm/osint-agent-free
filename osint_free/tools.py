"""Importing this module registers every tool; REGISTRY and TOOLS are what the agent uses."""
from . import tools_analysis, tools_core  # noqa: F401
from .registry import FINDINGS, REGISTRY, TOOLS  # noqa: F401
