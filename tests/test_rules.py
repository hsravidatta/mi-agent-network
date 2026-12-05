from mi_agent import rules


def test_minor_wan_alert_is_ruled_out():
    d = {"opsramp.alerts": {"alerts": [{"id": "ALR-1", "subject": "WanPacketLoss on wan-edge-01", "state": "WARNING",
                                        "description": "Packet loss 0.1%", "resource": "wan-edge-01"}]}}
    assert rules.analyze({"number": "INC1"}, d)["status"] == "ruled_out"


def test_dns_critical_is_contributing():
    d = {"opsramp.alerts": {"alerts": [{"id": "ALR-2", "subject": "ExternalDNSResolutionFailing on dns-resolver-prod",
                                        "state": "CRITICAL", "description": "SERVFAIL", "resource": "dns-resolver-prod"}]}}
    assert rules.analyze({"number": "INC1"}, d)["status"] == "contributing"
