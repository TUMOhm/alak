# AI Architecture (`PARTIAL` Runtime BYOM / `PLANNED` Multi-Agent Orchestrator)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [ADR-003](../architecture/ADRs/ADR-003-fail-closed-security-and-byom-ai.md)
- **Code References:** [`AiThreatAnalyzerService.cs`](../../Tum.Siem.Infrastructure/Detection/AiThreatAnalyzerService.cs), [`AiThreatAnalysisModels.cs`](../../Tum.Siem.Domain/Entities/Detection/AiThreatAnalysisModels.cs), `AiController.cs`

---

## 1. Hybrid Cloud + On-Premises AI Hosting (`IMPLEMENTED` BYOM Adapter)

TUM-OpenSIEM avoids external AI vendor lock-in via Bring-Your-Own-Model (BYOM) abstractions in `AiProviders`:

| Provider ID (`AiProviders`) | Hosting Mode | Default Endpoint | Use Case |
| :--- | :--- | :--- | :--- |
| **`ollama`** | Local / Air-Gapped On-Premises | `http://localhost:11434` | Sovereign SOC deployments with zero external telemetry egress. |
| **`openai-compatible`** | Local (vLLM / LM Studio) or Cloud API | Configured `BaseUrl` | Standard OpenAI chat-completions endpoints. |
| **`gemini`** | Cloud | `https://generativelanguage.googleapis.com` | Google Gemini threat triage integration. |
| **`anthropic`** | Cloud | `https://api.anthropic.com` | Anthropic Claude security reasoning. |

**Retired models:** a saved configuration keeps the model name it was saved with; an upgrade does not change it. OpenAI shuts down `gpt-4o` and `gpt-4o-mini` on 14 January 2027, so an administrator who uses one must enter another model, such as `gpt-6-luna`, on the AI page. Google already routes `gemini-2.5-flash` to `gemini-3.5-flash-lite`.

**Reasoning models at `api.openai.com`** (every model except GPT-3.5 and GPT-4 names) think before they answer. The request then leaves out the configured temperature and allows 25,000 tokens for thinking on top of the configured maximum. Thinking is billed as output.

---

## 2. Runtime Analysis Pipeline (`IMPLEMENTED`)

```mermaid
flowchart LR
    UI["Analyst Triage UI / API (ai:analyze)"] --> CTRL["AiController"]
    CTRL --> SVC["AiThreatAnalyzerService"]
    SVC --> SAN["ITumPiiSanitizer Re-Redaction"]
    SAN --> DELIM["Escape &lt;untrusted_telemetry_evidence&gt;"]
    DELIM --> SSRF["SSRF Metadata Host &amp; Scheme Guard (http/https)"]
    SSRF -->|Local: Ollama / vLLM| LOCAL["On-Premises Model"]
    SSRF -->|Cloud: OpenAI / Gemini / Anthropic| CLOUD["Cloud Model API"]
```

- **Transport Note:** `ValidateBaseUrl` permits both `http` and `https` schemes while blocking SSRF cloud-metadata hosts/IPs; TLS is **not** enforced in code on remote `http://` URLs, so operators must explicitly configure `https://` endpoints for external/cloud providers.
- **Configuration Persistence Paths:** When `ConnectionStrings:AppDatabase` is configured, `UpdateConfigAsync` persists configuration and API keys via PostgreSQL `IControlPlaneStore` rather than disk JSON; otherwise, configuration persists atomically in `{StorageDirectory}/ai_provider_config.json`. Operators must protect, rotate, and purge credentials from whichever backing store is active (API keys are never echoed unmasked in `AiProviderConfigResponse`).
- **Current Scope Boundary (`PARTIAL`):** Multi-agent SOC playbook orchestration and automated correlation loops remain unimplemented (`PLANNED` in [`FEATURES.md`](../FEATURES.md)).
