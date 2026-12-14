# Shared documentation

These documents apply across all platforms, for test release v0.1.2-test. [SPEC.md](SPEC.md) is the full
specification; the other files are shorter guides into it. Rule IDs start with **AIA**, short for **AI-agent attack**
(an intrusion run by an AI agent rather than a person).

To get started, use your platform's quickstart. To load the rules:

- **Microsoft Sentinel:** the [deploy kit](../microsoft/sentinel/deploy/README.md) (Deploy to Azure buttons and `az`
  commands; everything arrives disabled) and the read-only [pre-flight checks](../microsoft/sentinel/preflight/), as the
  [Microsoft quickstart](../microsoft/QUICKSTART.md) describes.
- **CrowdStrike:** the [import loader](../crowdstrike/import/README.md) (dry run first; rules created disabled, Detect
  only, never attached to a prevention policy).
- **SentinelOne:** the [import loader](../sentinelone/import/README.md) (dry run first; rules created as Draft, alert
  only, never enabled).

| File | What it covers |
|---|---|
| [SPEC.md](SPEC.md) | The current-state specification: behaviours, step model, cross-platform rules, response matrix, rollout modes and per-platform implementation |
| [KILL-CHAIN.md](KILL-CHAIN.md) | The host kill-chain step model and when a chain is treated as high confidence |
| [RESPONSE-MATRIX.md](RESPONSE-MATRIX.md) | Asset class × confidence → response, and what each platform can and can't do natively |
| [RULES-GUIDE.md](RULES-GUIDE.md) ([PDF](RULES-GUIDE.pdf)) | *Catching AI-Agent Intrusions*: what each Microsoft rule means in plain words: what it catches and ignores, the data it needs, Medium vs High, what to do first, blind spots |
| [DEPLOY.md](DEPLOY.md) | Deployment guide for defenders: classification, rollout modes, promotion checklists, first 15 minutes |
| [PRODUCTION-PILOT.md](PRODUCTION-PILOT.md) | Testing without a test environment: offline test lab, historical searches, a watch-only production pilot and staged promotion |
| [TUNING-WITH-AN-AGENT.md](TUNING-WITH-AN-AGENT.md) | How an AI coding agent can help tune detections for your own web applications, safely: proving normal behaviour from the app's code, narrow exclusions, test-lab proof, human approval |
