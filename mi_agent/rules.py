"""Network investigation rules. Owned by Network-Ops; change via PR to this repo."""
from __future__ import annotations

GATHER = [
    ("opsramp.alerts", {"minutes": 60, "lob": "Network"}),
]
CRITICAL_HINTS = ("dns", "proxy", "firewall", "linkdown", "bgp")


def _what(context: dict) -> str:
    svc = [x for x in (context.get("impacted_services") or []) if x]
    return f"the {svc[0]} outage" if svc else "this incident"


def analyze(context: dict, d: dict) -> dict:
    alerts = (d.get("opsramp.alerts") or {}).get("alerts", [])
    critical = [a for a in alerts if a["state"] == "CRITICAL" and any(h in a["subject"].lower() for h in CRITICAL_HINTS)]
    evidence = [f"alert:{a['id']} {a['subject']} ({a['state']}): {a.get('description')}" for a in alerts[:5]]
    if critical:
        return {"status": "contributing", "confidence": 0.6, "evidence": evidence, "proposed_actions": [],
                "hypothesis": f"Critical network alerts present ({critical[0]['subject']}); network may contribute"}
    if alerts:
        return {"status": "ruled_out", "confidence": 0.85, "evidence": evidence, "proposed_actions": [],
                "hypothesis": f"Only minor network signals ({alerts[0]['subject']}: {alerts[0].get('description')}); "
                              f"too small to explain {_what(context)}. Network ruled out."}
    return {"status": "ruled_out", "confidence": 0.8, "evidence": ["No network alerts in the last 60 minutes"],
            "proposed_actions": [], "hypothesis": "No network alerts in the last 60 minutes. Network ruled out."}
