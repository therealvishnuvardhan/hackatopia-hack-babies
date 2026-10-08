import type { AgentEvent, AgentName } from "../types";

const ORDER: AgentName[] = [
  "sbom", "vuln_intel", "reachability", "triage", "remediation", "verifier", "human_gate", "open_pr",
];

/** FR-28. TODO(frontend): running spinners, elapsed time, retry badge count, richer parallel-worker layout. */
export default function AgentTimeline({ events }: { events: AgentEvent[] }) {
  return (
    <section>
      <h2>Agent timeline</h2>
      <ol className="timeline">
        {ORDER.map((agent) => {
          const evs = events.filter((e) => e.agent === agent);
          const last = evs[evs.length - 1];
          const workers = agent === "reachability" ? evs.filter((e) => e.worker_id) : [];
          const retries = evs.filter((e) => e.status === "retry").length;
          return (
            <li key={agent} className={`step ${last?.status ?? "pending"}`}>
              <strong>{agent}</strong> <span>{last?.status ?? "pending"}</span>
              {retries > 0 && <span className="badge">retry ×{retries}</span>}
              {last?.detail && <em> {last.detail}</em>}
              {workers.length > 0 && (
                <div className="workers">
                  {workers.map((w) => (
                    <span key={w.worker_id} className={`worker ${w.status}`}>{w.worker_id}: {w.detail}</span>
                  ))}
                </div>
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
