# NOPE

No Unauthorized Prompt Execution. A standalone Go firewall and local web console for inspecting AI agent and MCP tool requests before they run.

## Features
- Policy allowlist enforcement using policy.json
- Secret detection (API keys, AWS keys, JWTs, passwords) with Block and Redact modes
- Shannon entropy check for high-randomness tokens
- Prompt-injection checks on tool descriptions and arguments
- Bulk MCP manifest audit endpoint (POST /api/audit-batch)
- SHA-256 tool schema fingerprinting to flag unexpected description changes
- Local LLM port scanner (GET /api/scan) for Ollama, LM Studio, vLLM, LocalAI, Text-Gen WebUI, and Open WebUI
- Embedded UI (//go:embed) with live policy editing, telemetry search/filtering, and CSV/JSON export

## Build & Run
- Run: go run .
- Test: go test -v ./...
- Build: go build -o nope.exe .

Runs on http://localhost:8080 by default (configurable via PORT).

## Endpoints
- POST /api/audit
- POST /api/audit-batch
- GET /api/scan
- GET/PUT /api/policy
- GET /api/events
- POST /api/events/clear
- GET /api/schemas
- GET /api/stats
- GET /health
