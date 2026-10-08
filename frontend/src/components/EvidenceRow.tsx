import type { ScoredFinding } from "../types";

/** US4 / FR-17: file:line evidence + recomputable score breakdown. */
export default function EvidenceRow({ item }: { item: ScoredFinding }) {
  const b = item.breakdown;
  return (
    <div className="evidence">
      {item.explanation && <p>{item.explanation}</p>}
      <p>{item.finding.summary}</p>
      {item.reach.evidence.length === 0 ? (
        <p><em>No usage found{item.reach.note ? ` (${item.reach.note})` : ""}.</em></p>
      ) : (
        <ul>
          {item.reach.evidence.map((e) => (
            <li key={`${e.file}:${e.line}`}><code>{e.file}:{e.line}</code> <pre>{e.snippet}</pre></li>
          ))}
        </ul>
      )}
      <p className="breakdown">
        score = {b.cvss} × {b.reach_weight} × {b.epss_factor.toFixed(2)} × {b.kev_boost} × {b.direct_boost} = <strong>{item.score.toFixed(2)}</strong>
      </p>
      <p>Fixed in: {item.finding.fixed_in.join(", ") || "n/a"}</p>
    </div>
  );
}
