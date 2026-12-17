# OSINT Agent Free

A free, local OSINT agent for disinformation research. It runs entirely on your own computer with a local model through [Ollama](https://ollama.com): **no API key, no cloud, no cost.**

Give it a task in plain language. It looks up public sources with tools, records each claim in an **evidence ledger** (source URL, confidence, reasoning) and writes a Markdown report. See [`examples/example-report.md`](examples/example-report.md) for a real run.

This is the free sibling of the Claude-powered `osint-agent`. It shares the same tool layer but has its own agent loop and no paid dependencies.

## Tools

| Tool | Source | Purpose |
|---|---|---|
| `fetch_page` | Target site | Title, meta tags, text excerpt, outbound links |
| `wayback_lookup` | Internet Archive | Page history, deleted content |
| `domain_rdap` | RDAP | Registrar, creation/expiry dates, nameservers |
| `cert_transparency` | crt.sh | Related hostnames from public certificates (retries once) |
| `compare_pages` | Two target pages | Copied or coordinated text |
| `extract_indicators` | Target site | Analytics/ad IDs, social links, on-page contact emails |
| `record_finding` | Internal | Evidence ledger entry |

## Safeguards

- Public http(s) addresses only; redirects re-validated; response size capped (SSRF guard).
- Hard step cap and a JSONL audit log of every tool call and output.
- **Citation check:** a finding is flagged in the report if its source host was never actually retrieved, which catches invented sources.
- **Ledger nudge:** small models often skip `record_finding`; the agent asks once for the missing findings before accepting the final answer.
- Observation and inference are kept separate in the prompt; shared IDs are treated as leads, not proof.

## Setup (Windows, Mac, Linux)

1. Install Ollama from ollama.com and pull a model that supports tools: `ollama pull llama3.1:8b` (about 5 GB; needs roughly 6 GB of free RAM. On smaller machines try `llama3.2:3b`).
2. Install: `pip install -e ".[dev]"`
3. Check the connection: `osint-free --check`
4. Run: `osint-free "Investigate example.com: what does the page say, who registered the domain, and how old is it?"`

Options: `--model`, `--url`, `--max-steps`. Environment: `OSINT_MODEL`, `OSINT_OLLAMA_URL`, `OSINT_MAX_STEPS`. Output goes to `reports/` (Markdown report) and `logs/` (audit log).

## Tests

`pytest -q` runs offline with a scripted fake model, so Ollama is not needed.

## Lessons from testing on a laptop CPU

- A run takes several minutes without a GPU, mostly model loading and generation.
- `llama3.1:8b` failed to load when free RAM was low (out-of-memory error from Ollama); close other programs or use a smaller model.
- The model skipped `record_finding` until nudged, which is why the nudge exists.
- crt.sh frequently times out or returns 5xx; the tool reports it as unavailable rather than guessing.
- Always compare the summary with the audit log. The log is the evidence; the model's wording is a lead.

## Limitations

- Small local models are far less reliable than frontier models: they may skip tools, over-claim, or loop. Treat output as leads and verify each source.
- Context is limited, so large pages are truncated before the model sees them.
- Not a substitute for analyst judgement or attribution work. Use only for lawful research on public information.

## License

MIT
