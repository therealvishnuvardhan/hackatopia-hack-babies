import type { AuditSnapshot } from "../types";
import DiffViewer from "./DiffViewer";

interface Props { snapshot: AuditSnapshot; onDecision: (approved: boolean) => void; }

/** FR-30. TODO(frontend): disable buttons after click, show rejected/failed states, PR link styling. */
export default function ApprovalPanel({ snapshot, onDecision }: Props) {
  const { remediation, status, pr_url } = snapshot;
  if (!remediation) return null;

  return (
    <section>
      <h2>Proposed fix</h2>
      <h3>{remediation.pr_title}</h3>
      <DiffViewer diff={remediation.diff} />
      <pre className="pr-body">{remediation.pr_body}</pre>
      {remediation.manual_review.length > 0 && (
        <p>Manual review (major bumps): {remediation.manual_review.map((c) => c.package).join(", ")}</p>
      )}
      {status === "awaiting_approval" && (
        <div className="actions">
          <button className="approve" onClick={() => onDecision(true)}>Approve &amp; open PR</button>
          <button className="reject" onClick={() => onDecision(false)}>Reject</button>
        </div>
      )}
      {status === "rejected" && <p>Rejected. No changes were made to the repository.</p>}
      {pr_url && <p>PR opened: <a href={pr_url} target="_blank" rel="noreferrer">{pr_url}</a></p>}
    </section>
  );
}
