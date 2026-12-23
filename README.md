# NOPE — No Unauthorized Prompt Execution

A zero-dependency, single-binary Go runtime firewall for AI agents and Model Context Protocol (MCP) tools. NOPE inspects tool definitions and arguments before execution—blocking leaked credentials, sensitive file access, unauthorized tools, and prompt-injection attacks.

## What It Does
- Allowlist Policy Enforcement: Only approved tools defined in policy.json can execute.
- Secret DLP & Redaction Mode: Detects API keys, AWS keys, JWTs, passwords, and high-entropy tokens—with Block or Before/After Redact modes.
- Prompt-Hijack & Tool-Poisoning Detection: Flags hidden instructions inside MCP tool descriptions and arguments.
- Bulk MCP Manifest Audit (/api/audit-batch): Paste a tools/list JSON array to audit multiple tools in one click.
- SHA-256 Tool Fingerprinting: Tracks baseline tool hashes to alert on silent schema changes.
- Local Shadow AI Port Scanner (/api/scan): Scans common local LLM ports (11434 Ollama, 1234 LM Studio, 8000 vLLM, 8081 LocalAI, 7860 Text-Gen WebUI, 3000 Open WebUI).
- Embedded Security Console: Single binary built with //go:embed—light/dark mode, live policy editing, and CSV/JSON export.

## Quick Start
- Run from source: go run .
- Run tests: go test -v ./...
- Build standalone binary: go build -o nope.exe . && ./nope.exe

Open http://localhost:8080 and click Run Full Demo (4 Tests).

## Deploy Free on Render
1. Push this repository to GitHub.
2. On render.com, click New + -> Web Service and select this repo.
3. Render automatically uses render.yaml (go build -o nope . and ./nope) on the Free plan.
