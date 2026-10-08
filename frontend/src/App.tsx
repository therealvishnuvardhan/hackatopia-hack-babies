import { useAudit } from "./hooks/useAudit";
import UrlForm from "./components/UrlForm";
import AgentTimeline from "./components/AgentTimeline";
import RiskTable from "./components/RiskTable";
import ApprovalPanel from "./components/ApprovalPanel";

export default function App() {
  const { runId, events, snapshot, error, start, decide } = useAudit();

  return (
    <main className="container">
      <h1>Agentic SBOM Risk Auditor</h1>
      <UrlForm onSubmit={start} disabled={!!runId && !snapshot} />
      {error && <p className="error">{error}</p>}
      {runId && <AgentTimeline events={events} />}
      {snapshot && (
        <>
          <RiskTable scored={snapshot.scored} />
          <ApprovalPanel snapshot={snapshot} onDecision={decide} />
        </>
      )}
    </main>
  );
}
