import { Fragment, useMemo, useState } from "react";
import type { ScoredFinding } from "../types";
import EvidenceRow from "./EvidenceRow";

type SortKey = "score" | "cvss";

/** FR-29. TODO(frontend): column polish, filters, show rank movement between CVSS order and risk order. */
export default function RiskTable({ scored }: { scored: ScoredFinding[] }) {
  const [sort, setSort] = useState<SortKey>("score");
  const [open, setOpen] = useState<string | null>(null);

  const rows = useMemo(
    () => [...scored].sort((a, b) => (sort === "score" ? b.score - a.score : b.finding.cvss - a.finding.cvss)),
    [scored, sort],
  );

  return (
    <section>
      <h2>Findings</h2>
      <div className="toggle">
        Sort by:
        <button className={sort === "score" ? "active" : ""} onClick={() => setSort("score")}>Risk score</button>
        <button className={sort === "cvss" ? "active" : ""} onClick={() => setSort("cvss")}>CVSS</button>
      </div>
      <table>
        <thead>
          <tr><th>#</th><th>Package</th><th>CVE</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Reach</th><th>Score</th></tr>
        </thead>
        <tbody>
          {rows.map((s, i) => (
            <Fragment key={s.finding.id}>
              <tr onClick={() => setOpen(open === s.finding.id ? null : s.finding.id)} className="clickable">
                <td>{i + 1}</td>
                <td>{s.finding.package} {s.finding.version}</td>
                <td>{s.finding.cve ?? s.finding.id}</td>
                <td>{s.finding.cvss.toFixed(1)}</td>
                <td>{(s.finding.epss * 100).toFixed(0)}%</td>
                <td>{s.finding.kev ? <span className="badge kev">KEV</span> : ""}</td>
                <td><span className={`badge ${s.reach.level}`}>{s.reach.level}</span></td>
                <td>{s.score.toFixed(2)}</td>
              </tr>
              {open === s.finding.id && (
                <tr><td colSpan={8}><EvidenceRow item={s} /></td></tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </section>
  );
}
