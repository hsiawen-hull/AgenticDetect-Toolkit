# Deployment guide (outline)

> **Outline only.** The full guide is published with the first release. **Don't deploy anything from this repo in
> production.** When rules land, each platform folder's **How to integrate** section explains how to try
> them in a lab or non-production environment only, with all response actions off.

The guide will walk defenders through:
1. Choosing their path, by the platforms they run (see the platform folders).
2. Log sources to enable. For EDR-only sites, sending IIS W3C logs to the SIEM is strongly recommended. Steps that run
   inside the web server process (no child processes) may be only partly visible to an EDR, depending on the product's
   telemetry, and the EDR lacks the HTTP request context needed to follow the full chain.
3. Classifying assets into classes A–E.
4. Allowlisting the site's own scanners, monitoring and management tools.
5. Setting up the platform's built-in notifications.
6. Rolling out from Audit to automated modes, with promotion checklists.
7. The first 15 minutes after a high-confidence alert.
8. Undoing each automated action.
