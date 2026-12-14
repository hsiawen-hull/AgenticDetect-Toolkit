# Shared documentation

These documents apply across all platforms. [SPEC.md](SPEC.md) is the full specification; the other files are
shorter guides into it.

| File | What it covers |
|---|---|
| [SPEC.md](SPEC.md) | The current-state specification: behaviours, step model, cross-platform rules, response matrix, rollout modes and per-platform implementation |
| [KILL-CHAIN.md](KILL-CHAIN.md) | The host kill-chain step model and when a chain is treated as high confidence |
| [RESPONSE-MATRIX.md](RESPONSE-MATRIX.md) | Asset class × confidence → response, and what each platform can and can't do natively |
| [RULES-GUIDE.md](RULES-GUIDE.md) ([PDF](RULES-GUIDE.pdf)) | *Catching AI-Agent Intrusions*: what each Microsoft rule means in plain words: what it catches and ignores, the data it needs, Medium vs High, what to do first, blind spots |
| [DEPLOY.md](DEPLOY.md) | Deployment guide for defenders: classification, rollout modes, promotion checklists, first 15 minutes |
| [PRODUCTION-PILOT.md](PRODUCTION-PILOT.md) | Testing without a test environment: offline test lab, historical searches, a watch-only production pilot and staged promotion |
| [TUNING-WITH-AN-AGENT.md](TUNING-WITH-AN-AGENT.md) | How an AI coding agent can help tune detections for your own web applications, safely: proving normal behaviour from the app's code, narrow exclusions, test-lab proof, human approval |
