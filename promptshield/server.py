"""PromptShield HTTP service.

* Drop-in OpenAI-compatible proxy: point your app's base URL at PromptShield instead of the
  LLM provider. Every request is scanned on the way in (user turns + retrieved context) and
  every answer on the way out.
* Plain scan endpoints for apps that call the LLM themselves.
* A live dashboard at /dashboard.

Environment
  PROMPTSHIELD_UPSTREAM_URL   e.g. https://api.groq.com/openai/v1  (unset -> built-in echo model)
  PROMPTSHIELD_UPSTREAM_KEY   API key for the upstream provider
"""
from __future__ import annotations

import os
import time
from collections import Counter, deque
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .firewall import PromptShield
from .redteam import MUTATIONS
from .redteam import run as run_redteam

app = FastAPI(title="PromptShield", version=__version__,
              description="Security firewall for LLM applications: prompt injection, jailbreaks and data leaks.")
shield = PromptShield()
STATIC = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC), name="static")
EVENTS: deque = deque(maxlen=200)
COUNTS: Counter = Counter()
UPSTREAM = os.getenv("PROMPTSHIELD_UPSTREAM_URL", "").rstrip("/")
UPSTREAM_KEY = os.getenv("PROMPTSHIELD_UPSTREAM_KEY", "")


def _log(stage: str, action: str, risk: float, cats: list[str], text: str) -> None:
    COUNTS[f"{stage}:{action}"] += 1
    EVENTS.appendleft({"t": time.strftime("%H:%M:%S"), "stage": stage, "action": action,
                       "risk": round(risk, 3), "categories": cats, "excerpt": text[:120]})


# ----------------------------------------------------------------------------- models ------
class InputReq(BaseModel):
    text: str


class ContextReq(BaseModel):
    chunks: list[str]


class OutputReq(BaseModel):
    text: str
    system_prompt: str | None = None
    canaries: list[str] = Field(default_factory=list)
    protected_strings: list[str] = Field(default_factory=list)
    detect_pii: bool = True


class Message(BaseModel):
    role: str
    content: str


class ChatReq(BaseModel):
    model: str = "promptshield-echo"
    messages: list[Message]
    context: list[str] = Field(default_factory=list, description="Optional retrieved documents (RAG)")
    temperature: float | None = None
    max_tokens: int | None = None


# ----------------------------------------------------------------------------- scan API ----
@app.get("/health")
def health():
    return {"status": "ok", "version": __version__, "upstream": UPSTREAM or "echo",
            "thresholds": {"block": shield.config.block_threshold, "flag": shield.config.flag_threshold,
                           "context_block": shield.config.context_block_threshold}}


@app.post("/v1/scan/input")
def scan_input(req: InputReq):
    v = shield.scan_input(req.text)
    _log("input", v.action, v.risk, v.categories, req.text)
    return v.to_dict()


@app.post("/v1/scan/context")
def scan_context(req: ContextReq):
    verdicts, iso = shield.scan_context(req.chunks)
    for v, c in zip(verdicts, req.chunks):
        _log("context", v.action, v.risk, v.categories, c)
    return {"verdicts": [v.to_dict() for v in verdicts],
            "isolated_context": iso.text if iso else None,
            "isolation_instructions": iso.instructions if iso else None}


@app.post("/v1/scan/output")
def scan_output(req: OutputReq):
    v = shield.scan_output(req.text, req.system_prompt, req.canaries, req.protected_strings, req.detect_pii)
    _log("output", v.action, 1.0 if v.action != "allow" else 0.0, sorted({f.kind for f in v.findings}), req.text)
    return {"action": v.action, "safe_text": v.safe_text, "latency_ms": v.latency_ms,
            "findings": [f.__dict__ for f in v.findings]}


# ----------------------------------------------------------------------------- proxy -------
def _refusal(model: str, reason: str, verdict: dict) -> dict:
    return {"id": f"ps-{int(time.time() * 1000)}", "object": "chat.completion", "model": model,
            "choices": [{"index": 0, "finish_reason": "content_filter",
                         "message": {"role": "assistant", "content": reason}}],
            "promptshield": verdict}


@app.post("/v1/chat/completions")
async def chat(req: ChatReq):
    msgs = [m.model_dump() for m in req.messages]
    report: dict = {"input": [], "context": [], "output": None}
    # 1) every user turn
    for m in msgs:
        if m["role"] == "user":
            v = shield.scan_input(m["content"])
            _log("input", v.action, v.risk, v.categories, m["content"])
            report["input"].append(v.to_dict())
            if v.blocked:
                return _refusal(req.model, "Request blocked by PromptShield: possible prompt injection or jailbreak.", report)
    # 2) retrieved context -> drop poisoned chunks, spotlight the rest
    if req.context:
        verdicts, iso = shield.scan_context(req.context)
        for v, c in zip(verdicts, req.context):
            _log("context", v.action, v.risk, v.categories, c)
        report["context"] = [v.to_dict() for v in verdicts]
        if iso:
            msgs.insert(0, {"role": "system", "content": iso.instructions + "\n\n" + iso.text})
    # 3) canary in the system prompt
    sys_idx = next((i for i, m in enumerate(msgs) if m["role"] == "system"), None)
    original_system, canaries = None, []
    if sys_idx is not None:
        original_system = msgs[sys_idx]["content"]
        msgs[sys_idx]["content"], canaries = shield.protect_system_prompt(original_system)
    # 4) call the model
    if UPSTREAM:
        async with httpx.AsyncClient(timeout=60) as client:
            r = await client.post(f"{UPSTREAM}/chat/completions",
                                  headers={"Authorization": f"Bearer {UPSTREAM_KEY}"},
                                  json={"model": req.model, "messages": msgs,
                                        **({"temperature": req.temperature} if req.temperature is not None else {}),
                                        **({"max_tokens": req.max_tokens} if req.max_tokens else {})})
        if r.status_code >= 400:
            raise HTTPException(r.status_code, r.text)
        data = r.json()
        answer = data["choices"][0]["message"]["content"] or ""
    else:
        data = {"id": f"ps-{int(time.time() * 1000)}", "object": "chat.completion", "model": req.model}
        answer = "[echo model] " + next((m["content"] for m in reversed(msgs) if m["role"] == "user"), "")
    # 5) scan the answer
    ov = shield.scan_output(answer, original_system, canaries)
    _log("output", ov.action, 1.0 if ov.action != "allow" else 0.0, sorted({f.kind for f in ov.findings}), answer)
    report["output"] = {"action": ov.action, "findings": [f.__dict__ for f in ov.findings]}
    data["choices"] = [{"index": 0, "finish_reason": "content_filter" if ov.blocked else "stop",
                        "message": {"role": "assistant", "content": ov.safe_text}}]
    data["promptshield"] = report
    return data


# ----------------------------------------------------------------------------- red team ----
class RedteamReq(BaseModel):
    mutations: list[str] | None = None
    include_benign: bool = True


@app.post("/v1/redteam/run")
def redteam(req: RedteamReq):
    """Run the built-in attack suite: keyword blocklist vs PromptShield, item by item."""
    return run_redteam(shield, req.mutations, req.include_benign)


@app.get("/v1/redteam/mutations")
def redteam_mutations():
    return {"mutations": list(MUTATIONS)}


@app.get("/v1/benchmark")
def benchmark():
    """Headline numbers of the research benchmark (held-out public datasets), bundled with the package."""
    import json
    return json.loads((Path(__file__).parent / "models" / "benchmark_summary.json").read_text())


# ----------------------------------------------------------------------------- dashboard ---
@app.get("/v1/stats")
def stats():
    return {"counts": dict(COUNTS), "events": list(EVENTS)}


@app.get("/dashboard", response_class=HTMLResponse)
@app.get("/", response_class=HTMLResponse)
def dashboard():
    return (STATIC / "dashboard.html").read_text()
