"""Network investigation rules. Owned by Network-Ops; change via PR to this repo.

Evidence: OpsRamp network alerts + SolarWinds Orion (devices not up, active alerts, saturated interfaces), all read
through the platform's governed tool API. A device that is down/critical AND in the incident's scope (impacted CIs or
services) is a root cause; out-of-scope or minor signals are reported but the network is ruled out.
"""
from __future__ import annotations

GATHER = [
    ("opsramp.alerts", {"minutes": 60, "lob": "Network"}),
    ("solarwinds.nodes", {"only_problems": True}),
    ("solarwinds.alerts", {}),
    ("solarwinds.interfaces", {"busy_pct": 90}),
]
CRITICAL_HINTS = ("dns", "proxy", "firewall", "linkdown", "bgp")
DOWN = (2, 12, 14)            # Orion status: Down, Unreachable, Critical


def _what(context: dict) -> str:
    svc = [x for x in (context.get("impacted_services") or []) if x]
    return f"the {svc[0]} outage" if svc else "this incident"


def _in_scope(caption: str, context: dict) -> bool:
    scope = " ".join((context.get("impacted_cis") or []) + (context.get("impacted_services") or [])
                     + [context.get("symptoms") or ""]).lower()
    c = (caption or "").lower()
    return bool(c) and (c in scope or any(k in scope for k in ("internet", "wan", "dns", "vpn", "network"))
                        and any(k in c for k in ("wan", "proxy", "dns", "fw", "vpn", "core")))


def analyze(context: dict, d: dict) -> dict:
    alerts = (d.get("opsramp.alerts") or {}).get("alerts", [])
    nodes = (d.get("solarwinds.nodes") or {}).get("nodes", [])
    sw_alerts = (d.get("solarwinds.alerts") or {}).get("alerts", [])
    busy = (d.get("solarwinds.interfaces") or {}).get("interfaces", [])
    evidence = [f"alert:{a['id']} {a['subject']} ({a['state']}): {a.get('description')}" for a in alerts[:4]]
    evidence += [f"solarwinds:node {n['Caption']} {n.get('StatusText')} (loss {n.get('PercentLoss')}%, "
                 f"{n.get('ResponseTime')} ms)" for n in nodes[:4]]
    evidence += [f"solarwinds:alert {a.get('EntityCaption')}: {a.get('TriggeredMessage')}" for a in sw_alerts[:3]]
    evidence += [f"solarwinds:interface {i.get('NodeCaption')} {i.get('Caption')} at "
                 f"{max(i.get('InPercentUtil') or 0, i.get('OutPercentUtil') or 0):.0f}%" for i in busy[:2]]
    sw_ok = "_error" not in (d.get("solarwinds.nodes") or {})

    down = [n for n in nodes if n.get("Status") in DOWN]
    down_scope = [n for n in down if _in_scope(n.get("Caption", ""), context)]
    if down_scope:
        n = down_scope[0]
        return {"status": "root_cause", "confidence": 0.85, "evidence": evidence,
                "proposed_actions": [f"Fail over or restore {n['Caption']} (Network-Ops)"],
                "hypothesis": f"SolarWinds shows {n['Caption']} ({n.get('MachineType')}, {n.get('Location')}) "
                              f"{n.get('StatusText', 'down').lower()}; it is in the path of {_what(context)}"}
    critical = [a for a in alerts if a["state"] == "CRITICAL" and any(h in a["subject"].lower() for h in CRITICAL_HINTS)]
    if critical or down:
        what = critical[0]["subject"] if critical else f"{down[0]['Caption']} {down[0].get('StatusText', '').lower()}"
        return {"status": "contributing", "confidence": 0.6, "evidence": evidence, "proposed_actions": [],
                "hypothesis": f"Network problem present ({what}); may contribute to {_what(context)}"}
    minor = [f"{a['subject']}: {a.get('description')}" for a in alerts[:1]] + [
        f"{n['Caption']} {n.get('StatusText', '').lower()} (loss {n.get('PercentLoss')}%)" for n in nodes[:1]]
    src = "OpsRamp and SolarWinds" if sw_ok else "OpsRamp (SolarWinds not reachable)"
    if minor:
        return {"status": "ruled_out", "confidence": 0.85, "evidence": evidence, "proposed_actions": [],
                "hypothesis": f"Only minor network signals in {src} ({'; '.join(minor)}); too small to explain "
                              f"{_what(context)}. Network ruled out."}
    return {"status": "ruled_out", "confidence": 0.8, "evidence": evidence or ["No network alerts in the last 60 minutes"],
            "proposed_actions": [], "hypothesis": f"No network alerts or unhealthy devices in {src}. Network ruled out."}
