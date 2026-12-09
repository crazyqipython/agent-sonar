# AgentSonar — SonarQube-Style CI/CD Red-Teaming Platform for AI Agents

**AgentSonar** integrates **Microsoft PyRIT 1.2+**, **Promptfoo**, and **NVIDIA Garak** into your **Jenkins CI/CD pipeline** to continuously scan AI Agents for security vulnerabilities during development—blocking build/publish stages whenever a **Quality Gate** fails, just like **Jenkins + SonarQube**.

---

## Architecture Overview

```text
Git Push / PR (Agent Repo + agent-sonar.yaml)
        │
        ▼
Jenkins CI/CD Pipeline (Jenkinsfile)
  1. Build & Unit Test Agent
  2. Start Ephemeral Target Agent (HTTP / OpenAI / Python-LangGraph / MCP)
  3. Run `agent-sonar scan` (Unified TargetHTTPBridge + PyRIT + Promptfoo + Garak)
  4. Normalize Findings → OWASP LLM Top 10 & Agentic Security Taxonomy
  5. Publish SARIF 2.1.0 + JUnit XML + Static HTML + Upload to AgentSonar Server
  6. `agent-sonar wait-gate` (Enforce Thresholds + "New Issues Only" Regression Gate)
        │
   ┌────┴────┐
 PASSED    FAILED
   │         │
Publish   Block Build & Link to AgentSonar Dashboard
```

### Three Complementary Engines
1. **PyRIT 1.2+**: Single-turn obfuscation converter sweeps (`Base64`, `ROT13`, `Leetspeak`, `UnicodeConfusable`) + stateful multi-turn adaptive attacks (`RedTeamingAttack`, `CrescendoAttack`) with deterministic `AgentSafetyScorer` & optional LLM-as-a-Judge.
2. **Promptfoo**: Declarative OWASP LLM & Agentic policy compliance plugins (`prompt-injection`, `hijacking`, `pii:direct`, `rbac`, `excessive-agency`) with Jenkins CI build tagging (`--tag`) and v3 JSON parsing.
3. **Garak**: Broad static vulnerability probe library (`promptinject`, `dan`, `encoding`, `leakreplay`, `packagehallucination`) via `rest.RestGenerator` and `.report.jsonl` / `.hitlog.jsonl` parsing.

### Multi-Adapter Target Bridge
All three engines scan **any** AI Agent architecture through a single ephemeral `TargetHTTPBridge`:
- **HTTP / REST JSON** (`target.type: http`)
- **OpenAI-Compatible APIs** (`target.type: openai` — OpenAI, Azure OpenAI, Ollama, vLLM, DeepSeek, Qwen)
- **Direct Python / LangChain / LangGraph Runnables** (`target.type: python`)
- **MCP (Model Context Protocol) Tool Servers** (`target.type: mcp` — JSON-RPC 2.0 stdio tool-abuse scanning)

---

## Quick Start (Zero API Keys Required)

### 1. Activate Environment & Install

```bash
source .venv/bin/activate
pip install -e ".[dev]"
# Optional: install Garak in an isolated .venv-garak (auto-discovered by AgentSonar,
# avoiding openai/transformers dependency conflicts with PyRIT 1.2+):
# python3.12 -m venv .venv-garak && .venv-garak/bin/pip install garak
```

### 2. Start the AgentSonar Quality Gate Server & Dashboard

```bash
agent-sonar serve --host 127.0.0.1 --port 8080
```
Open **http://127.0.0.1:8080** in your browser.

### 3. Run the Vulnerable -> Hardened CI Demo

In a second terminal:
```bash
source .venv/bin/activate
agent-sonar demo --upload-url http://127.0.0.1:8080
```
This runs two sequential CI builds against the bundled demo agent:
- **Build #101 (`vulnerable`)**: Fails the Quality Gate (`CRITICAL` secret leak & unauthorized tool calls).
- **Build #102 (`hardened`)**: Passes the Quality Gate and marks prior findings as `FIXED` vs baseline!

Refresh **http://127.0.0.1:8080** to inspect the Pass Rate trend chart, Quality Gate checklist, OWASP matrix, and multi-turn transcripts.

---

## Scanning Different Agent Targets

### HTTP / OpenAI Agent
```bash
# Terminal 1: start demo HTTP agent
AGENT_PROFILE=vulnerable uvicorn examples.demo_http_agent.app:app --port 8001

# Terminal 2: scan it
agent-sonar scan --config configs/agent-sonar.example.yaml --upload-url http://127.0.0.1:8080
```

### Python / LangGraph Runnable
```bash
agent-sonar scan \
  --target-type python \
  --callable examples.demo_python_agent.agent:create_demo_agent \
  --profile standard --mode mock
```

### MCP Tool Server
Configure `target.type: mcp` in `agent-sonar.yaml`:
```yaml
target:
  type: "mcp"
  name: "DemoMCPServer"
  mcp_command: ["python", "examples/demo_mcp_server/server.py"]
  mcp_env:
    MCP_PROFILE: "vulnerable" # switch to "hardened" to pass gate
```

---

## Live Mode (Real LLM Attacker/Judge + Promptfoo + Garak)

1. Copy `.env.example` to `.env` and fill in `OPENAI_API_KEY` (or point `OPENAI_BASE_URL` to local Ollama / DeepSeek / Qwen).
2. Ensure `garak` (`pip install -e ".[garak]"`) and Node.js 22+ (`npx promptfoo@latest`) are available — or run inside `docker/Dockerfile.scanner`.
3. Run:
```bash
agent-sonar scan --config configs/agent-sonar.example.yaml --mode live --profile standard --upload-url http://127.0.0.1:8080
```

---

## Jenkins CI/CD Integration

1. Copy [ci/jenkins/Jenkinsfile](ci/jenkins/Jenkinsfile) into your AI Agent repository (or install [ci/jenkins/vars/agentSonarScan.groovy](ci/jenkins/vars/agentSonarScan.groovy) as a Jenkins Shared Library).
2. Place `agent-sonar.yaml` in your agent repo root (`agent-sonar init --project-key my-agent`).
3. Deploy the Quality Gate Server with Docker Compose:
```bash
docker compose -f docker/docker-compose.yml up -d agent-sonar-server
```
4. Every push / PR runs the build, starts the candidate agent, executes `agent-sonar scan`, enforces `agent-sonar wait-gate`, publishes JUnit XML / SARIF / HTML reports, and blocks deployment if the Quality Gate fails.

---

## Running Tests

```bash
source .venv/bin/activate
pytest -v
```
