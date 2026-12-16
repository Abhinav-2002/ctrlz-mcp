"""FastMCP server exposing CtrlZ transactional safety and rollback tools."""

from .server import build_mcp_server

__all__ = ["build_mcp_server"]
