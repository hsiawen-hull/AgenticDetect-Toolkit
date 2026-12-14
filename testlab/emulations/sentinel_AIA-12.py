"""Sentinel scheduled rule AIA-12 (microsoft/sentinel/rules/AIA-12_ServerTalksToLLMAPI.yaml, hourly): an internal server talks
to LLM APIs / resellers.

Mirrors: Servers = DeviceInfo DeviceType =~ "Server" or OSPlatform has "Server" (or a class A-D watchlist host);
DeviceNetworkEvents RemoteUrl has_any (LLMDomains, verbatim; any ActionType); CommonSecurityLog SourceIP in the class
A-D watchlist IPs and coalesce(DestinationHostName, RequestURL) has_any LLMDomains; summarize per TargetHost;
AllowNets / AllowHosts. Note the two branches group under different TargetHost values (DeviceName FQDN vs CEF
SourceHostName), as in KQL.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, ts  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-12"
CONFIDENCE = "Medium"
VIA = ["edr", "fw"]
TABLES = ["DeviceNetworkEvents", "CommonSecurityLog", "DeviceInfo"]
RULE_REF = "microsoft/sentinel/rules/AIA-12_ServerTalksToLLMAPI.yaml"
RULES = ['AIA-12']
DOMAINS = ("api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.deepseek.com",
           "open.bigmodel.cn", "api.x.ai", "openrouter.ai", "api.moonshot.cn", "dashscope.aliyuncs.com", "xcai.pro",
           "api.mistral.ai", "api.groq.com", "api.together.xyz", "api.cohere.com", "api.cohere.ai", "api.perplexity.ai",
           "api.fireworks.ai", "api.siliconflow.cn", "api.minimax.chat", "ark.cn-beijing.volces.com",
           "qianfan.baidubce.com", "api.hunyuan.cloud.tencent.com")
RULE_TEXT = ['let LLMDomains = dynamic([' + ", ".join('"%s"' % d for d in DOMAINS) + "]);",
             '| where DeviceType =~ "Server" or OSPlatform has "Server"']


def detect(tables, ctx):
    servers = {r.get("DeviceId") for r in tables.get("DeviceInfo", [])
               if (r.get("DeviceType") or "").lower() == "server" or "server" in (r.get("OSPlatform") or "").lower()}
    server_hosts = {k for k, c in ctx.classes.items() if c in "ABCD" and not k.replace(".", "").isdigit()}
    server_ips = ctx.server_ips()
    groups = {}
    for r in tables.get("DeviceNetworkEvents", []):
        url = (r.get("RemoteUrl") or "").lower()
        if not any(d in url for d in DOMAINS):
            continue
        if r.get("DeviceId") in servers or host_key(r.get("DeviceName")) in server_hosts:
            groups.setdefault(r.get("DeviceName") or "", []).append((ts(r.get("TimeGenerated")), url, r.get("LocalIP")))
    for r in tables.get("CommonSecurityLog", []):
        if r.get("SourceIP") not in server_ips:
            continue
        dest = (r.get("DestinationHostName") or r.get("RequestURL") or "").lower()
        if any(d in dest for d in DOMAINS):
            groups.setdefault(r.get("SourceHostName") or "", []).append((ts(r.get("TimeGenerated")), dest, r.get("SourceIP")))
    out = []
    for host, xs in groups.items():
        hk, tip = host_key(host), xs[0][2]
        if S.suppressed(ctx, tip, hk):
            continue
        out.append(S.alert("AIA-12", max(x[0] for x in xs), hk, ctx, "%s -> %s (%d conns)" % (
            host or tip, ",".join(sorted({x[1] for x in xs}))[:80], len(xs)), target_ip=tip))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("web")
ALERT_FILTER = S.pilot_ok
