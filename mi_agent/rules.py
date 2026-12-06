"""Network investigation rules. Owned by Network-Ops; change via PR to this repo.

Evidence, all read through the platform's governed tool API:
  - OpsRamp network alerts (SolarWinds, AWS CloudWatch and Azure Monitor network data arrive here),
  - ServiceNow ITOM Health (Event Management) alerts on network CIs,
  - Dynatrace problems whose root cause is a network entity.
A device that is down/unreachable AND in the incident's scope (impacted CIs or services) is a root cause; out-of-scope
or minor signals are reported but the network is ruled out.
"""
from __future__ import annotations

GATHER = [
    ("opsramp.alerts", {"minutes": 60, "lob": "Network"}),
    ("sn.itom.alerts", {}),
    ("dynatrace.problems", {"minutes": 120}),
]
CRITICAL_HINTS = ("dns", "proxy", "firewall", "linkdown", "bgp")
DOWN_HINTS = ("down", "unreachable", "nodedown", "linkdown", "not responding")
NET_WORDS = ("wan", "proxy", "dns", "fw", "firewall", "vpn", "core", "switch", "router", "lb-", "edge")


def _what(context: dict) -> str:
    svc = [x for x in (context.get("impacted_services") or []) if x]
    return f"the {svc[0]} outage" if svc else "this incident"


def _in_scope(name: str, context: dict) -> bool:
    scope = " ".join((context.get("impacted_cis") or []) + (context.get("impacted_services") or [])
                     + [context.get("symptoms") or ""]).lower()
    c = (name or "").lower()
    return bool(c) and (c in scope or any(k in scope for k in ("internet", "wan", "dns", "vpn", "network"))
                        and any(k in c for k in NET_WORDS))


def _signals(d: dict) -> list[dict]:
    """One list of network signals from every source: {source, device, text, critical, down}."""
    out = []
    for a in (d.get("opsramp.alerts") or {}).get("alerts", []):
        t = f"{a.get('subject')}: {a.get('description') or ''}"
        out.append({"source": f"opsramp:{a.get('id')}", "device": a.get("resource") or "", "text": t,
                    "critical": a.get("state") == "CRITICAL", "down": any(h in t.lower() for h in DOWN_HINTS)})
    for a in (d.get("sn.itom.alerts") or {}).get("alerts", []):
        node = a.get("node") or a.get("ci") or ""
        if not any(k in node.lower() for k in NET_WORDS):
            continue
        t = f"{a.get('type') or ''} {a.get('description') or ''}".strip()
        out.append({"source": f"itom:{a.get('number')}", "device": node, "text": t,
                    "critical": str(a.get("severity")) in ("1", "Critical"), "down": any(h in t.lower() for h in DOWN_HINTS)})
    for p in (d.get("dynatrace.problems") or {}).get("problems", []):
        rc = p.get("root_cause") or ""
        if not any(k in rc.lower() for k in NET_WORDS):
            continue
        t = f"{p.get('id')} {p.get('title')}"
        out.append({"source": f"dynatrace:{p.get('id')}", "device": rc, "text": t,
                    "critical": p.get("severity") == "AVAILABILITY", "down": any(h in t.lower() for h in DOWN_HINTS)})
    return out


def analyze(context: dict, d: dict) -> dict:
    sig = _signals(d)
    evidence = [f"{s['source']} {s['device']}: {s['text']}" for s in sig[:8]]
    sources = [n for n, k in (("OpsRamp", "opsramp.alerts"), ("ServiceNow ITOM", "sn.itom.alerts"),
                              ("Dynatrace", "dynatrace.problems")) if "_error" not in (d.get(k) or {})]
    src = ", ".join(sources) or "no reachable source"

    down_scope = [s for s in sig if s["down"] and (s["critical"] or "down" in s["text"].lower()) and _in_scope(s["device"], context)]
    if down_scope:
        s = down_scope[0]
        return {"status": "root_cause", "confidence": 0.85, "evidence": evidence,
                "proposed_actions": [f"Fail over or restore {s['device']} (Network-Ops)"],
                "hypothesis": f"{s['device']} is down ({s['text'].strip()}, {s['source'].split(':')[0]}); "
                              f"it is in the path of {_what(context)}"}
    critical = [s for s in sig if s["critical"] and (s["down"] or any(h in s["text"].lower() for h in CRITICAL_HINTS))]
    if critical:
        return {"status": "contributing", "confidence": 0.6, "evidence": evidence, "proposed_actions": [],
                "hypothesis": f"Network problem present ({critical[0]['text'].strip()}); may contribute to {_what(context)}"}
    if sig:
        minor = "; ".join(s["text"].strip() for s in sig[:2])
        return {"status": "ruled_out", "confidence": 0.85, "evidence": evidence, "proposed_actions": [],
                "hypothesis": f"Only minor network signals in {src} ({minor}); too small to explain "
                              f"{_what(context)}. Network ruled out."}
    return {"status": "ruled_out", "confidence": 0.8, "evidence": evidence or ["No network alerts in the last 60 minutes"],
            "proposed_actions": [], "hypothesis": f"No network alerts or problems in {src}. Network ruled out."}
