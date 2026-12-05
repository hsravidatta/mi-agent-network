from mi_agent import rules


def test_minor_wan_alert_is_ruled_out():
    d = {"opsramp.alerts": {"alerts": [{"id": "ALR-1", "subject": "WanPacketLoss on wan-edge-01", "state": "WARNING",
                                        "description": "Packet loss 0.1%", "resource": "wan-edge-01"}]}}
    assert rules.analyze({"number": "INC1"}, d)["status"] == "ruled_out"


def test_dns_critical_is_contributing():
    d = {"opsramp.alerts": {"alerts": [{"id": "ALR-2", "subject": "ExternalDNSResolutionFailing on dns-resolver-prod",
                                        "state": "CRITICAL", "description": "SERVFAIL", "resource": "dns-resolver-prod"}]}}
    assert rules.analyze({"number": "INC1"}, d)["status"] == "contributing"


def test_rule_out_names_the_incident_service():
    d = {"opsramp.alerts": {"alerts": [{"id": "A", "subject": "WanPacketLoss on wan-edge-01", "state": "WARNING",
                                        "description": "Packet loss 0.1%", "resource": "wan-edge-01"}]}}
    f = rules.analyze({"number": "INC2", "impacted_services": ["Corporate Email"]}, d)
    assert "Corporate Email" in f["hypothesis"] and "SAP" not in f["hypothesis"]
