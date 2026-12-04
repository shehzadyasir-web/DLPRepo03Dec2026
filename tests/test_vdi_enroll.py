from dlp.agents import AgentService


def test_vdi_reuses_agent_id(store, tmp_path, svc):
    from dlp.agents import FleetMixin
    agents = AgentService(store, tmp_path / "data", False, svc.policy_service)
    tok = agents.create_enrollment_token("gold", "vdi-pool", 5, 7, "admin")
    body = {"enrollment_token": tok["token"], "agent_id": "ag-vdi-test-001", "host": "VDI-WS01",
            "os": "windows", "vdi_mode": True, "golden_image_id": "win11-fin-2026q1", "session_id": "s1"}
    r1 = agents.enroll(body)
    body2 = {**body, "agent_id": "ag-should-not-stick", "session_id": "s2"}
    r2 = agents.enroll(body2)
    assert r1["agent_id"] == r2["agent_id"] == "ag-vdi-test-001"
    rows = store.db.execute("SELECT * FROM agent_vdi_sessions WHERE golden_image_id = ?", ("win11-fin-2026q1",))
    assert len(rows) == 1 and rows[0]["agent_id"] == "ag-vdi-test-001"