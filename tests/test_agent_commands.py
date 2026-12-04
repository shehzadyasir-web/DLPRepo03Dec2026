from dlp.agent_commands import AgentCommandService


def test_queue_and_deliver_command(store):
    svc = AgentCommandService(store)
    svc.ensure_table()
    cmd = svc.queue("agent-abc", "isolate", "admin", {"incident_id": "INC-1"}, server_hosts=["dlp.local"])
    pending = svc.pending_for("agent-abc")
    assert len(pending) == 1 and pending[0]["kind"] == "isolate"
    svc.acknowledge("agent-abc", cmd["id"], "applied", "")
    assert svc.pending_for("agent-abc") == []