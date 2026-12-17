"""Free OSINT agent: runs on your own computer with Ollama. No API key, no cost."""
import argparse
import datetime
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import requests

from .tools import FINDINGS, REGISTRY, TOOLS

OLLAMA_URL = os.getenv("OSINT_OLLAMA_URL", "http://localhost:11434")
DEFAULT_MODEL = os.getenv("OSINT_MODEL", "llama3.1:8b")
MAX_STEPS = int(os.getenv("OSINT_MAX_STEPS", "12"))
TOOL_OUTPUT_LIMIT = 6000  # small local models have short context windows

SYSTEM = """You are an OSINT analyst assistant for disinformation and influence-operation research.

How to work:
1. Always use the tools to look things up. Never answer from memory about a website or domain.
2. For a domain: call fetch_page on its URL, domain_rdap for registration data, and cert_transparency for related hostnames.
3. After each tool result that supports a claim, call record_finding with the claim, the exact source URL you fetched, a confidence (low, medium or high) and short reasoning.
4. When you have enough evidence, stop calling tools and write a short final summary of what you found and what you could not verify.

Rules:
- Public sources only. Do not target private individuals.
- Separate what a source shows from what you infer. Never present inference as fact.
- Shared analytics IDs, similar text or similar hosting are leads, not proof of common control.
- If a tool returns an error, say so. Do not invent results."""


@dataclass
class Result:
    summary: str
    steps: int
    finished: bool
    findings: list = field(default_factory=list)
    touched_hosts: set = field(default_factory=set)
    log_path: Path | None = None


def _host(value: str) -> str | None:
    return urlparse(value if "://" in value else "//" + value).hostname


def citation_ok(finding: dict, touched_hosts: set) -> bool:
    """A finding's source is credible only if a tool actually touched that host in this run."""
    return _host(finding["source"]) in touched_hosts


def _ollama_tools() -> list[dict]:
    return [
        {"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
        for t in TOOLS
    ]


def chat(model: str, messages: list[dict], url: str = OLLAMA_URL) -> dict:
    """One call to the local Ollama server. Returns the assistant message."""
    payload = {
        "model": model,
        "messages": messages,
        "tools": _ollama_tools(),
        "stream": False,
        "options": {"num_ctx": 8192, "temperature": 0.2},
    }
    try:
        r = requests.post(f"{url.rstrip('/')}/api/chat", json=payload, timeout=600)
    except requests.ConnectionError as e:
        raise RuntimeError(f"Cannot reach Ollama at {url}. Start the Ollama app and try again.") from e
    if r.status_code == 404:
        raise RuntimeError(f"Model '{model}' not found. Run: ollama pull {model}")
    if r.status_code != 200:
        raise RuntimeError(f"Ollama error {r.status_code}: {r.text[:300]}")
    return r.json()["message"]


def _args(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def run(task, model=DEFAULT_MODEL, url=OLLAMA_URL, max_steps=MAX_STEPS, log_dir="logs", chat_fn=None) -> Result:
    chat_fn = chat_fn or chat
    FINDINGS.clear()
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    log_path = Path(log_dir) / f"{datetime.datetime.now():%Y%m%d-%H%M%S-%f}.jsonl"

    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": task}]
    touched: set = set()
    summary, finished, steps = "Stopped: step limit reached before a final answer.", False, 0
    nudged = False

    with log_path.open("w", encoding="utf-8") as log:
        for step in range(max_steps):
            steps = step + 1
            msg = chat_fn(model, messages, url)
            messages.append(msg)
            calls = msg.get("tool_calls") or []

            if not calls:
                if not FINDINGS and touched and not nudged:
                    nudged = True  # small models often skip record_finding; ask once
                    messages.append({"role": "user", "content": (
                        "You have not recorded any findings. Call record_finding once for each factual claim "
                        "in your summary, using the exact URL you fetched as source_url. Then give your final summary again.")})
                    continue
                summary = (msg.get("content") or "").strip() or "(The model gave no summary; see the evidence ledger.)"
                finished = True
                break

            for call in calls:
                name = call["function"]["name"]
                args = _args(call["function"].get("arguments"))
                try:
                    out = REGISTRY[name](**args)
                except Exception as e:  # tool errors go back to the model
                    out = {"error": str(e)}
                out_str = json.dumps(out, default=str)
                for key in ("url", "url_a", "url_b", "domain"):
                    if isinstance(args.get(key), str) and (h := _host(args[key])):
                        touched.add(h)
                for key in ("final_url", "final_url_a", "final_url_b"):
                    if isinstance(out, dict) and out.get(key) and (h := _host(out[key])):
                        touched.add(h)
                log.write(json.dumps({"step": step, "tool": name, "input": args, "output": out_str[:20000]}) + "\n")
                print(f"[step {steps}] {name}({json.dumps(args)[:100]})")
                messages.append({"role": "tool", "tool_name": name, "content": out_str[:TOOL_OUTPUT_LIMIT]})

    return Result(summary, steps, finished, list(FINDINGS), touched, log_path)


def write_report(task: str, result: Result, out_dir="reports") -> Path:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    path = Path(out_dir) / f"report-{datetime.datetime.now():%Y%m%d-%H%M%S}.md"
    lines = [
        "# OSINT report (free / local model)\n",
        f"**Task:** {task}\n",
        f"**Generated:** {datetime.datetime.now():%Y-%m-%d %H:%M}  |  **Steps:** {result.steps}  |  "
        f"**Completed:** {'yes' if result.finished else 'no (step limit)'}\n",
        "## Summary\n",
        result.summary,
        "\n## Evidence ledger\n",
    ]
    for i, f in enumerate(result.findings, 1):
        flag = "" if citation_ok(f, result.touched_hosts) else "  \n   ⚠ Source host was not retrieved in this run, verify manually."
        lines.append(
            f"{i}. **{f['claim']}** (confidence: {f['confidence']})  \n"
            f"   Source: {f['source']}  \n   Reasoning: {f['reasoning']}{flag}\n"
        )
    lines.append("\n_Automated output from a small local model. Verify every finding against its source._\n")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def check(url: str, model: str) -> None:
    """Test the connection to Ollama and list installed models."""
    try:
        r = requests.get(f"{url.rstrip('/')}/api/tags", timeout=10)
        r.raise_for_status()
    except requests.RequestException as e:
        raise SystemExit(f"Cannot reach Ollama at {url}: {e}\nStart the Ollama app (Start menu) and try again.")
    names = [m["name"] for m in r.json().get("models", [])]
    print(f"Connected to Ollama at {url}")
    print("Installed models:", ", ".join(names) or "none")
    installed = model in names or (":" not in model and f"{model}:latest" in names)
    print(f"Model '{model}' is ready." if installed else f"Model '{model}' is NOT installed. Run: ollama pull {model}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Free OSINT agent powered by a local Ollama model.")
    ap.add_argument("task", nargs="*", help="Investigation task in plain language")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--url", default=OLLAMA_URL, help="Ollama server (default: http://localhost:11434)")
    ap.add_argument("--max-steps", type=int, default=MAX_STEPS)
    ap.add_argument("--check", action="store_true", help="Test the Ollama connection and list installed models")
    args = ap.parse_args()
    if args.check:
        return check(args.url, args.model)
    if not args.task:
        ap.error("a task is required (or use --check)")
    task = " ".join(args.task)
    try:
        result = run(task, model=args.model, url=args.url, max_steps=args.max_steps)
    except RuntimeError as e:
        raise SystemExit(f"Run failed: {e}")
    print("\n" + result.summary)
    print(f"\nReport: {write_report(task, result)}\nAudit log: {result.log_path}")


if __name__ == "__main__":
    main()