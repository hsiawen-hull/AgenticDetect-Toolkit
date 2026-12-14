"""Sentinel scheduled rule AIA-10 (microsoft/sentinel/rules/AIA-10_LLMEndpointProbing.yaml, hourly): LLM / agent-endpoint
probing against servers that host no LLM.

Mirrors: W3CIISLog csUriStem and CommonSecurityLog URL path (parse_url Path, else the part before '?') matching the
LLM-path regex (verbatim); TargetHost !in LLMHosts (watchlist Type=LLMHost; none in the lab fixtures); summarize per
(SrcIP, TargetHost); AllowNets / AllowHosts.
"""
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, kql_regex, ts  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-10"
CONFIDENCE = "Low"
VIA = ["web", "fw"]
TABLES = ["W3CIISLog", "CommonSecurityLog"]
RULE_REF = "microsoft/sentinel/rules/AIA-10_LLMEndpointProbing.yaml"
LLMPATH = r'(?i)^/(v1/(models|chat/completions|completions|messages|embeddings|responses)|api/(chat|generate|tags|embeddings|show|pull|ps)|ollama/|v1beta/models|\.well-known/ai-plugin\.json|openai/deployments/)'
RULES = ["AIA-10"]
RULE_TEXT = S.BLOCK_RULE_TEXT + [LLMPATH]
RX = kql_regex(LLMPATH)


def detect(tables, ctx):
    groups = {}
    for r in S.iis(tables):
        if RX.search(r.get("csUriStem") or ""):
            groups.setdefault((r.get("cIP"), r.get("Computer") or ""), []).append((r["_t"], r.get("csUriStem"), r.get("sIP")))
    for r in tables.get("CommonSecurityLog", []):
        url = S.cef_url(r)
        path = urllib.parse.urlparse(url).path if "://" in url else url.split("?")[0]
        if url and RX.search(path):
            groups.setdefault((r.get("SourceIP"), r.get("DestinationHostName") or ""), []).append(
                (ts(r.get("TimeGenerated")), url, r.get("DestinationIP")))
    out = []
    for (src, host), xs in groups.items():
        hk = host_key(host)
        if (hk and hk in getattr(ctx, "llm_hosts", set())) or S.suppressed(ctx, src, hk):
            continue
        out.append(S.alert("AIA-10", max(x[0] for x in xs), hk, ctx, "%s probed %d LLM path(s): %s" % (
            src, len(xs), xs[0][1]), src_ip=src, target_ip=sorted({x[2] for x in xs if x[2]})))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("web")
ALERT_FILTER = S.pilot_ok
