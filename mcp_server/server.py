#!/usr/bin/env python3
"""vpc-path MCP server (stdio transport).

Speaks newline-delimited JSON-RPC 2.0, which is what MCP clients expect on
stdio. Three tools, all read-only: explain a path, name the first blocker, and
list what one address can reach.

Topology source, in order of precedence:
  VPC_PATH_TOPOLOGY=/path/to/topology.json   (fixture or saved capture)
  VPC_PATH_SOURCE=aws                        (live account, read-only boto3)
  otherwise                                  (bundled demo fixture)
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vpcpath.engine import explain, find_blocking_rule, list_reachable_peers  # noqa: E402
from vpcpath.fixtures import load  # noqa: E402

SERVER_INFO = {"name": "vpc-path", "version": "0.1.0"}
DEFAULT_TOPOLOGY = ROOT / "evals" / "scenarios" / "demo-network.json"

TOOLS = [
    {
        "name": "explain_path",
        "description": ("Explain hop by hop why one IP address can or cannot reach another "
                        "on a given port inside AWS VPCs: security groups, network ACLs, "
                        "route tables and peering, in order, with the first blocker named."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_ip": {"type": "string", "description": "Private IP of the client"},
                "destination_ip": {"type": "string", "description": "Private or public IP of the target"},
                "port": {"type": "integer", "default": 443},
                "protocol": {"type": "string", "default": "tcp"},
            },
            "required": ["source_ip", "destination_ip"],
        },
    },
    {
        "name": "find_blocking_rule",
        "description": "Return only the element that drops the traffic, with a one-line summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_ip": {"type": "string"},
                "destination_ip": {"type": "string"},
                "port": {"type": "integer", "default": 443},
                "protocol": {"type": "string", "default": "tcp"},
            },
            "required": ["source_ip", "destination_ip"],
        },
    },
    {
        "name": "list_reachable_peers",
        "description": ("For one source address, list every known ENI and whether the flow "
                        "is permitted, with the blocking element when it is not."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_ip": {"type": "string"},
                "port": {"type": "integer", "default": 443},
                "protocol": {"type": "string", "default": "tcp"},
            },
            "required": ["source_ip"],
        },
    },
]


def _topology():
    path = os.environ.get("VPC_PATH_TOPOLOGY")
    if path:
        return load(path)
    if os.environ.get("VPC_PATH_SOURCE", "").lower() == "aws":
        from vpcpath.aws_source import collect  # imported lazily; boto3 optional
        return collect()
    return load(DEFAULT_TOPOLOGY)


def _call_tool(name: str, args: dict) -> dict:
    topology = _topology()
    port = int(args.get("port", 443))
    protocol = args.get("protocol", "tcp")
    if name == "explain_path":
        payload = explain(topology, args["source_ip"], args["destination_ip"], port, protocol)
    elif name == "find_blocking_rule":
        payload = find_blocking_rule(topology, args["source_ip"], args["destination_ip"],
                                     port, protocol)
    elif name == "list_reachable_peers":
        payload = {"peers": list_reachable_peers(topology, args["source_ip"], port, protocol)}
    else:
        raise ValueError(f"unknown tool {name}")
    return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
            "isError": False}


def handle(message: dict) -> dict | None:
    method = message.get("method")
    msg_id = message.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO}}
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = message.get("params") or {}
        try:
            result = _call_tool(params.get("name", ""), params.get("arguments") or {})
        except Exception as exc:  # noqa: BLE001 - surfaced to the client, not swallowed
            return {"jsonrpc": "2.0", "id": msg_id,
                    "result": {"content": [{"type": "text", "text": f"error: {exc}"}],
                               "isError": True}}
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}
    if msg_id is None:
        return None
    return {"jsonrpc": "2.0", "id": msg_id,
            "error": {"code": -32601, "message": f"method not found: {method}"}}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None,
                                         "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        reply = handle(message)
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
