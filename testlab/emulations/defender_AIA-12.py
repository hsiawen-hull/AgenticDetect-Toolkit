"""Defender XDR custom detection AIA-12 (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-12"): a server talks to
LLM APIs or resellers, NRT, over DeviceNetworkEvents.

Mirrors: RemoteUrl has_any (the 22 LLM domains, verbatim) -> case-insensitive substring; ActionType in
("ConnectionSuccess", "ConnectionAttempt", "HttpConnectionInspected", "SslConnectionInspected"). Scope: server device
groups only, never AIA-Class-E -> ctx.asset_class(host) != "E".
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-12"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceNetworkEvents"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-12)"
RULES = ['AIA-12']
DOMAINS = ("api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.deepseek.com",
           "open.bigmodel.cn", "api.x.ai", "openrouter.ai", "api.moonshot.cn", "dashscope.aliyuncs.com", "xcai.pro",
           "api.mistral.ai", "api.groq.com", "api.together.xyz", "api.cohere.com", "api.cohere.ai", "api.perplexity.ai",
           "api.fireworks.ai", "api.siliconflow.cn", "api.minimax.chat", "ark.cn-beijing.volces.com",
           "qianfan.baidubce.com", "api.hunyuan.cloud.tencent.com")
ACTIONS = ("ConnectionSuccess", "ConnectionAttempt", "HttpConnectionInspected", "SslConnectionInspected")
RULE_TEXT = ['| where RemoteUrl has_any (' + ", ".join('"%s"' % d for d in DOMAINS) + ")",
             '| where ActionType in ("ConnectionSuccess", "ConnectionAttempt", "HttpConnectionInspected", "SslConnectionInspected")']


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceNetworkEvents", []):
        url = (r.get("RemoteUrl") or "").lower()
        if r.get("ActionType") not in ACTIONS or not any(d in url for d in DOMAINS):
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.asset_class(hk) == "E":
            continue
        out.append(_kql.alert(r, "Timestamp", hk, ctx, "%s -> %s (%s)" % (hk, r.get("RemoteUrl"),
                                                                          r.get("InitiatingProcessFileName"))))
    return out
