import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import agent


class BurpConfigTests(unittest.TestCase):
    def command(self, path):
        completed = subprocess.CompletedProcess(["claude"], 0, stdout='{"result":"done"}')
        with patch.object(agent, "MCP_CONFIG", str(path)), patch.object(
            agent.subprocess, "run", return_value=completed,
        ) as run:
            agent.run_agent("Synthetic task")
        return run.call_args.args[0]

    def test_missing_config_runs_without_mcp_servers(self):
        with tempfile.TemporaryDirectory() as temp:
            command = self.command(Path(temp) / "burp-mcp.json")
        config = command[command.index("--mcp-config") + 1]
        tools = command[command.index("--allowedTools") + 1]
        self.assertEqual(json.loads(config), {"mcpServers": {}})
        self.assertNotIn("mcp__burp", tools)
        self.assertIn("Bash(curl:*)", tools)
        self.assertIn("--strict-mcp-config", command)

    def test_existing_config_keeps_burp_tools(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "burp-mcp.json"
            path.touch()
            command = self.command(path)
        self.assertEqual(command[command.index("--mcp-config") + 1], str(path))
        self.assertIn("mcp__burp__send_http1_request", command[command.index("--allowedTools") + 1])


import os as _os  # audit round 2: run_agent now refuses an UNCONFINED autonomous launch;
_PRIOR_ISO = {}


def setUpModule():
    # these tests mock subprocess and exercise result parsing, not network policy — declare
    # an isolated context so the mandatory-isolation gate does not block the mocked launch.
    _PRIOR_ISO["v"] = _os.environ.get("CBH_AGENT_ISOLATED")
    _os.environ["CBH_AGENT_ISOLATED"] = "1"


def tearDownModule():
    if _PRIOR_ISO.get("v") is None:
        _os.environ.pop("CBH_AGENT_ISOLATED", None)
    else:
        _os.environ["CBH_AGENT_ISOLATED"] = _PRIOR_ISO["v"]
