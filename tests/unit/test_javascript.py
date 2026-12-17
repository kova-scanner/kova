import socket
import subprocess
import pytest
from typer.testing import CliRunner

from kova_core.cli import app
from kova_core.native import scan_native

MARK = "synthetic-secret-do-not-print"
CASES = [
    (
        "JS-001",
        "ts",
        "import Client from 'openai'; const opts={apiKey:'"
        + MARK
        + "'} as const; new Client(opts)",
        "'" + MARK + "'",
        "process.env.KEY",
    ),
    (
        "JS-001",
        "js",
        "const Anthropic = require('@anthropic-ai/sdk');new Anthropic({apiKey:'" + MARK + "'})",
        "'" + MARK + "'",
        "process.env.KEY",
    ),
    (
        "JS-002",
        "jsx",
        "import {OpenAI as SDK} from 'openai'; const view=<div/>;new SDK({dangerouslyAllowBrowser:true})",
        "true",
        "false",
    ),
    (
        "JS-003",
        "tsx",
        "import * as agents from '@openai/agents'; const foo=<div/>; new agents.Runner({traceIncludeSensitiveData:true})",
        "true",
        "false",
    ),
    (
        "JS-004",
        "cjs",
        "const {generateText: gen}=require('ai');gen({experimental_telemetry:{isEnabled:true,recordInputs:true}})",
        "isEnabled:true",
        "isEnabled:false",
    ),
    (
        "JS-004",
        "mts",
        "import {streamText} from 'ai';streamText({experimental_telemetry:{isEnabled:true,recordOutputs:true}})",
        "recordOutputs:true",
        "recordOutputs:false",
    ),
    (
        "MCP-003",
        "mjs",
        "import {StreamableHTTPClientTransport as Transport} from '@modelcontextprotocol/sdk/client/streamableHttp.js';new Transport(new URL('http://remote.invalid'))",
        "remote.invalid",
        "localhost",
    ),
    (
        "MCP-001",
        "cts",
        "import {SSEClientTransport} from '@modelcontextprotocol/sdk/client/sse.js';new SSEClientTransport(new URL('https://remote.invalid'),{requestInit:{headers:{Authorization:'Bearer "
        + MARK
        + "'}}})",
        "'Bearer " + MARK + "'",
        "process.env.TOKEN",
    ),
    (
        "MCP-001",
        "js",
        "const {StdioClientTransport}=require('@modelcontextprotocol/sdk/client/stdio.js');new StdioClientTransport({env:{API_KEY:'"
        + MARK
        + "'}})",
        "'" + MARK + "'",
        "process.env.KEY",
    ),
]


@pytest.mark.parametrize(("rule", "ext", "source", "bad", "good"), CASES)
@pytest.mark.parametrize("mode", ["positive", "safe", "broken"])
def test_js(tmp_path, rule, ext, source, bad, good, mode):
    if mode == "safe":
        source = source.replace(bad, good)
    if mode == "broken":
        source += "\nconst broken = ["
    (tmp_path / ("app." + ext)).write_text(source)
    result = scan_native(tmp_path, [])
    assert MARK not in result.model_dump_json()
    assert bool(result.errors) == (mode == "broken"), result.errors
    assert [f.source_rule for f in result.findings] == (
        ["KOVA-" + rule] if mode == "positive" else []
    )


@pytest.mark.parametrize(
    "body",
    [
        "function foo(Client){new Client({apiKey:'fake'})}",
        "const fn = Client => new Client({apiKey:'fake'})",
        "function f(){const Client = Local; new Client({apiKey:'fake'})}",
        "new Client({apiKey:process.env.KEY})",
        "new Client({apiKey:'fake',...runtime})",
        "// new Client({apiKey:'fake'})",
        "const doc = \"new Client({apiKey:'fake'})\"",
    ],
)
def test_js_ignores_unrelated(tmp_path, body):
    (tmp_path / "index.ts").write_text("import Client from 'openai';\n" + body)
    result = scan_native(tmp_path, [])
    assert not result.errors
    assert not result.findings


def test_js_offline(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        pytest.fail("unexpected runtime access")

    monkeypatch.setattr(socket.socket, "connect", fail)
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(subprocess, "Popen", fail)
    (tmp_path / "index.ts").write_text("throw new Error('unreachable');\n" + CASES[0][2])
    output = tmp_path / "reports"
    res = CliRunner().invoke(
        app, ["scan", str(tmp_path), "--offline", "-f", "json,sarif,table", "-o", str(output)]
    )
    assert res.exit_code == 1
    assert MARK not in res.output
    assert all(MARK not in p.read_text() for p in output.iterdir())
