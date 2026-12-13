# Response matrix (outline)

> **Outline only.** Published with the first release.

Responses depend on **what the asset is** and **how confident the detection is**:

- **Asset classes A–E:**
  - A: identity and core.
  - B: critical single-instance service.
  - C: redundant or low-impact internet-facing.
  - D: internal non-critical.
  - E: endpoints.
  - Untagged assets are treated as B.
- **Rollout modes:** every platform starts in **Audit** (detect and notify only) before any automated action is enabled.
- **Safety principles:**
  - nothing deletes data;
  - IP blocks target one validated attacker address and expire;
  - identity and critical servers are never isolated automatically;
  - every automated action has a documented undo.

This document will also list, per platform, which responses are available natively and which are not.
