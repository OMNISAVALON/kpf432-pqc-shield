# -*- coding: utf-8 -*-
"""
KPF-432 PQC Shield — Antigravity MCP App Server (Stdlib-Only JSON-RPC 2.0)
===========================================================================
Wraps kpf432_shield.py (unchanged PyPI core) with:
  - MCP resource ui://kpf432-shield/radar.html (text/html;profile=mcp-app)
  - Tool #9: kpf432_radar_pane (aux_pane + global entrypoints)
  - App visibility metadata (_meta.ui.visibility = ["model", "app"]) on all 9 tools
  - Dual stdio framing support (ndjson and Content-Length)
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional

_SERVER_DIR = Path(__file__).resolve().parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

import kpf432_shield  # noqa: E402

RADAR_UI_URI = "ui://kpf432-shield/radar.html"
DEFAULT_SAMPLE_TARGETS: List[str] = [
    "cloudflare.com:443",
    "github.com:443",
    "google.com:443",
]


def _build_tools_schema() -> List[Dict[str, Any]]:
    tools: List[Dict[str, Any]] = []
    for base_tool in kpf432_shield._MCP_TOOLS:
        t = copy.deepcopy(base_tool)
        meta = dict(t.get("_meta") or {})
        ui_meta = dict(meta.get("ui") or {})
        ui_meta["visibility"] = ["model", "app"]
        meta["ui"] = ui_meta
        t["_meta"] = meta
        tools.append(t)

    tools.append(
        {
            "name": "kpf432_radar_pane",
            "title": "KPF-432 PQC Shield",
            "description": (
                "Open the interactive 8-axis Kintsugi PQC Resilience Radar, Live TLS "
                "X25519MLKEM768 & Chrome Mar 2027 prober, and Unicode BiDi / Claim Hygiene "
                "inspector in the Antigravity side pane. All arguments are optional."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Optional repository or directory path to audit immediately upon opening.",
                    },
                    "probe_target": {
                        "type": "string",
                        "description": "Optional host[:port] (e.g. cloudflare.com:443) to probe immediately.",
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["observe", "hybrid", "enforce", "ai-accelerated-2027"],
                        "default": "ai-accelerated-2027",
                        "description": "Policy mode used for repository evaluation.",
                    },
                },
            },
            "_meta": {
                "ui": {
                    "resourceUri": RADAR_UI_URI,
                    "visibility": ["model", "app"],
                },
                "com.google.antigravity/ui": {
                    "entrypoints": [
                        {
                            "type": "aux_pane",
                            "title": "KPF-432 PQC Shield",
                            "hideFloatingComposer": True,
                        },
                        {
                            "type": "global",
                            "title": "KPF-432 PQC Shield",
                        },
                    ]
                },
            },
        }
    )
    return tools


_APP_TOOLS: List[Dict[str, Any]] = _build_tools_schema()


def _render_radar_mcp_app_html() -> str:
    env_html = os.environ.get("KPF432_APP_HTML", "").strip()
    html_path = Path(env_html) if env_html else (_SERVER_DIR / "radar_mcp_app.html")
    raw_html = html_path.read_text(encoding="utf-8")

    sdk_path = _SERVER_DIR / "ext_apps_sdk.js"
    sdk_script_block = ""
    if sdk_path.exists():
        sdk_js = sdk_path.read_text(encoding="utf-8")
        exp_idx = sdk_js.rfind("export{")
        if exp_idx != -1:
            exp_tail = sdk_js[exp_idx:]
            m_app = re.search(r"([A-Za-z0-9_$]+)\s+as\s+App\b", exp_tail)
            m_thm = re.search(r"([A-Za-z0-9_$]+)\s+as\s+applyDocumentTheme\b", exp_tail)
            m_vars = re.search(r"([A-Za-z0-9_$]+)\s+as\s+applyHostStyleVariables\b", exp_tail)
            if m_app:
                body_js = sdk_js[:exp_idx]
                app_v = m_app.group(1)
                thm_v = m_thm.group(1) if m_thm else "null"
                vars_v = m_vars.group(1) if m_vars else "null"
                sdk_script_block = (
                    '<script type="module">\n'
                    + body_js
                    + f"\nwindow.__KPF432_MCP_SDK__ = {{ App: {app_v}, applyDocumentTheme: {thm_v}, applyHostStyleVariables: {vars_v} }};\n"
                    + "</script>"
                )
    return raw_html.replace("<!--__KPF432_MCP_EXT_APPS_SDK_INJECT__-->", sdk_script_block)


def _build_radar_pane_result(arguments: Dict[str, Any]) -> Dict[str, Any]:
    path_arg = str(arguments.get("path") or "").strip()
    probe_arg = str(arguments.get("probe_target") or "").strip()
    mode = str(arguments.get("mode") or "ai-accelerated-2027").strip() or "ai-accelerated-2027"

    payload: Dict[str, Any] = {
        "success": True,
        "status": "READY",
        "version": kpf432_shield.VERSION,
        "default_policy": mode,
        "sample_targets": list(DEFAULT_SAMPLE_TARGETS),
        "defensive_guardrail": "DEFENSIVE_HARDENING_ONLY",
    }
    summary_parts = [f"KPF-432 PQC Shield v{kpf432_shield.VERSION} radar is ready (policy: {mode})."]

    if path_arg:
        audit_res = kpf432_shield._mcp_dispatch_tool(
            "kpf432_rebalance_plan",
            {"path": path_arg, "mode": mode},
        )
        payload["initial_audit"] = audit_res
        h_idx = audit_res.get("holistic_radar", {}).get("harmonic_resilience_index")
        summary_parts.append(f"Audited {path_arg}: harmonic_index={h_idx}, posture={audit_res.get('posture')}.")

    if probe_arg:
        probe_res = kpf432_shield._mcp_dispatch_tool(
            "kpf432_probe_tls",
            {"target": probe_arg},
        )
        payload["initial_probe"] = probe_res
        summary_parts.append(
            f"Probed {probe_arg}: tls={probe_res.get('tls_version')}, pqc_kex={probe_res.get('pqc_kex_group') or 'none'}."
        )

    return {
        "content": [{"type": "text", "text": " ".join(summary_parts)}],
        "structuredContent": payload,
        "isError": False,
    }


def handle_rpc_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

    method = str(msg.get("method") or "")
    msg_id = msg.get("id")
    is_notif = ("id" not in msg) or (msg_id is None and method.startswith("notifications/"))
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        req_proto = str(params.get("protocolVersion") or "2024-11-05")
        proto = req_proto if req_proto.startswith("202") else "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": {
                    "name": "kpf432-pqc-shield-app",
                    "version": kpf432_shield.VERSION,
                },
            },
        }

    if method == "notifications/initialized" or is_notif:
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "resources/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "resources": [
                    {
                        "uri": RADAR_UI_URI,
                        "name": "KPF-432 PQC Shield Radar",
                        "description": "Interactive 8-axis Kintsugi PQC resilience radar, live TLS X25519MLKEM768 prober, and BiDi/Claim hygiene panel.",
                        "mimeType": "text/html;profile=mcp-app",
                        "_meta": {"ui": {"prefersBorder": False}},
                    }
                ]
            },
        }

    if method == "resources/read":
        uri = str(params.get("uri") or "")
        if uri == RADAR_UI_URI:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "contents": [
                        {
                            "uri": RADAR_UI_URI,
                            "mimeType": "text/html;profile=mcp-app",
                            "text": _render_radar_mcp_app_html(),
                            "_meta": {"ui": {"prefersBorder": False}},
                        }
                    ]
                },
            }
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": _APP_TOOLS}}

    if method == "tools/call":
        t_name = str(params.get("name") or "")
        t_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not t_name:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Missing tool name"}}
        try:
            if t_name == "kpf432_radar_pane":
                result_obj = _build_radar_pane_result(t_args)
            else:
                res = kpf432_shield._mcp_dispatch_tool(t_name, t_args)
                result_obj = {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                    "structuredContent": res,
                    "isError": False,
                }
            return {"jsonrpc": "2.0", "id": msg_id, "result": result_obj}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": str(exc)}}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def _configure_stdio_utf8() -> None:
    os.environ.setdefault("PYTHONUTF8", "1")
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _write_rpc_response(out_buf: Any, resp: Dict[str, Any], framed: bool) -> None:
    body = json.dumps(resp, ensure_ascii=False).encode("utf-8")
    if framed:
        hdr = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        out_buf.write(hdr + body)
    else:
        out_buf.write(body + b"\n")
    out_buf.flush()


def main() -> int:
    _configure_stdio_utf8()
    inp = sys.stdin.buffer
    out = sys.stdout.buffer
    max_bytes = 4 * 1024 * 1024
    while True:
        line = inp.readline()
        if not line:
            break
        stripped = line.strip()
        if not stripped:
            continue
        framed = False
        payload_bytes: Optional[bytes] = None
        pre_error: Optional[Dict[str, Any]] = None
        if stripped.lower().startswith(b"content-length:"):
            framed = True
            raw_len = stripped.split(b":", 1)[1].strip()
            while True:
                hdr_line = inp.readline()
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break
            try:
                length = int(raw_len)
            except ValueError:
                length = -1
            if length <= 0 or length > max_bytes:
                pre_error = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: invalid or oversized Content-Length"},
                }
            else:
                payload_bytes = inp.read(length)
        else:
            payload_bytes = stripped

        if pre_error is not None:
            _write_rpc_response(out, pre_error, framed)
            continue

        try:
            msg = json.loads((payload_bytes or b"").decode("utf-8"))
        except Exception as exc:
            _write_rpc_response(
                out,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                framed,
            )
            continue

        real_stdout = sys.stdout
        sys.stdout = sys.stderr
        try:
            resp = handle_rpc_message(msg)
        finally:
            sys.stdout = real_stdout

        if resp is not None:
            _write_rpc_response(out, resp, framed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
