"""Falcon custom IOA rule AIA-12a (crowdstrike/falcon_custom_ioa.md, "Supporting rules"): Domain Name (Win), Domain
.*(api.openai.com|...|xcai.pro).*, scoped to classes A-D only (prevention policies of server host groups; untagged =
B = server policy) -> ctx.asset_class != E. Medium, Detect only. No image exclusions set (approved apps are a
district addition).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _falcon_ioa as F  # noqa: E402

PLATFORM = "falcon"
AIA = "AIA-12"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["falcon:DnsRequest"]
RULE_REF = "crowdstrike/falcon_custom_ioa.md (AIA-12a)"
RULES = ["AIA-12a"]
DOMAIN = r'.*(api\.openai\.com|api\.anthropic\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|openrouter\.ai|api\.moonshot\.cn|dashscope\.aliyuncs\.com|xcai\.pro).*'
RULE_TEXT = [DOMAIN]


def detect(tables, ctx):
    out = []
    for e in tables.get("falcon:DnsRequest", []):
        if e.get("event_platform") == "Win" and F.full(DOMAIN, e.get("DomainName")) and \
                ctx.asset_class(e.get("ComputerName") or "") != "E":
            out.append(F.alert("AIA-12a Medium: server resolves LLM API or reseller", e, ctx, "%s by %s" % (
                e.get("DomainName"), e.get("ContextBaseFileName"))))
    return out
