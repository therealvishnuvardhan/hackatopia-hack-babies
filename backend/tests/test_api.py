import json
import time

from fastapi.testclient import TestClient

from app import runs
from app.main import app


def wait_for(client, run_id, statuses, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        snap = client.get(f"/audit/{run_id}").json()
        if snap["status"] in statuses:
            return snap
        time.sleep(0.05)
    raise AssertionError(f"run stuck in {snap['status']}")


def sse(client, run_id):
    events, name = [], None
    with client.stream("GET", f"/audit/{run_id}/stream") as r:
        for line in r.iter_lines():
            if line.startswith("event:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                events.append((name, json.loads(line.split(":", 1)[1])))
    return events


def test_full_flow_over_http(stubs):
    with TestClient(app) as client:
        run_id = client.post("/audit", json={"repo_url": "https://github.com/example/demo-repo"}).json()["run_id"]
        snap = wait_for(client, run_id, {"awaiting_approval"})
        assert snap["scored"][0]["finding"]["package"] == "pyyaml" and snap["remediation"]["diff"]
        assert snap["pr_url"] is None

        events = sse(client, run_id)                       # replay, then done
        assert events[-1] == ("done", {"status": "awaiting_approval"})
        agents = [(e["agent"], e["status"]) for name, e in events if name == "agent"]
        assert agents[0] == ("sbom", "running") and agents[-1] == ("human_gate", "waiting")
        workers = {e["worker_id"] for name, e in events if name == "agent" and e["agent"] == "reachability"}
        assert len(workers) == 2

        assert client.post(f"/audit/{run_id}/decision", json={"approved": True}).json() == {"status": "resumed"}
        snap = wait_for(client, run_id, {"completed"})
        assert snap["pr_url"]
        assert client.post(f"/audit/{run_id}/decision", json={"approved": True}).status_code == 409
        assert sse(client, run_id)[-1] == ("done", {"status": "completed"})

        # history: listed while in memory, and still served from disk after a restart
        row = client.get("/audits").json()[0]
        assert row["run_id"] == run_id and row["status"] == "completed" and row["l2"] == 1 and row["changes"] == 1
        runs.RUNS.clear()
        assert client.get("/audits").json()[0]["run_id"] == run_id
        assert client.get(f"/audit/{run_id}").json()["pr_url"] == snap["pr_url"]
        assert sse(client, run_id)[-1] == ("done", {"status": "completed"})
        assert client.post(f"/audit/{run_id}/decision", json={"approved": True}).status_code == 404


def test_validation_and_404():
    with TestClient(app) as client:
        assert client.post("/audit", json={"repo_url": "file:///etc/passwd"}).status_code == 422
        assert client.post("/audit", json={"repo_url": "https://github.com/a/b --upload-pack=x"}).status_code == 422
        assert client.get("/audit/nope").status_code == 404
