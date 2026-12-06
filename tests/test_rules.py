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


def test_device_down_in_scope_is_root_cause():
    d = {"opsramp.alerts": {"alerts": [{"id": "ALR-9", "subject": "NodeDown on proxy-zs-01", "state": "CRITICAL",
                                        "description": "Node not responding (SolarWinds)", "resource": "proxy-zs-01"}]}}
    f = rules.analyze({"number": "INC3", "impacted_services": ["Internet access"], "impacted_cis": ["proxy-zs-01"]}, d)
    assert f["status"] == "root_cause" and "proxy-zs-01" in f["hypothesis"]


def test_itom_and_dynatrace_signals_are_used():
    d = {"opsramp.alerts": {"alerts": []},
         "sn.itom.alerts": {"alerts": [{"number": "Alert0010001", "node": "wan-edge-01", "type": "Packet loss",
                                        "severity": "4", "description": "0.1% loss"}]},
         "dynatrace.problems": {"problems": [{"id": "P-1", "title": "High CPU", "root_cause": "vm-sap-db-01",
                                              "severity": "RESOURCE_CONTENTION"}]}}
    f = rules.analyze({"number": "INC4", "impacted_services": ["SAP S/4HANA Order-to-Cash"]}, d)
    assert f["status"] == "ruled_out" and "ServiceNow ITOM" in f["hypothesis"]
    assert any("itom:Alert0010001" in e for e in f["evidence"]) and not any("vm-sap-db-01" in e for e in f["evidence"])
