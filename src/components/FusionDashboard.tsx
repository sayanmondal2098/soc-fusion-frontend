import { Background, Controls, ReactFlow } from "@xyflow/react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bot,
  CheckCircle2,
  Clipboard,
  Database,
  FileJson,
  FileText,
  GitBranch,
  Network,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  TimerReset,
  XCircle
} from "lucide-react";
import { useMemo, useState } from "react";
import { displayIndicatorType } from "../utils/detection";
import { defaultSources, sourceLabel } from "../services/fusionRules";
import { runFusionInvestigation, runSingleSource } from "../services/fusionService";
import { FusionEvidence, FusionRun, FusionSource, FusionSourceResult, LlmFusionMerge } from "../types/fusion";

const tabs = ["Overview", "Source Results", "Unified Evidence", "Timeline", "Graph", "Raw Bundle", "Report"] as const;
type DashboardTab = (typeof tabs)[number];

const sourceOrder: FusionSource[] = [
  "virustotal",
  "abuseipdb",
  "urlhaus",
  "mitre",
  "internal_indicators",
  "otx_misp",
  "llm"
];

export function FusionDashboard() {
  const [query, setQuery] = useState("8.8.8.8");
  const [selectedSources, setSelectedSources] = useState<FusionSource[]>(defaultSources);
  const [run, setRun] = useState<FusionRun | null>(null);
  const [activeTab, setActiveTab] = useState<DashboardTab>("Overview");
  const [isRunning, setIsRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const detectedType = useMemo(() => {
    return run?.query_type ?? "ipv4";
  }, [run]);

  async function handleRunFullFusion() {
    if (!query.trim()) {
      setError("Enter an IOC or threat query before running fusion.");
      return;
    }
    setIsRunning(true);
    setError(null);
    try {
      const result = await runFusionInvestigation({ value: query.trim(), selectedSources });
      setRun(result);
      setActiveTab("Overview");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Fusion run failed.");
    } finally {
      setIsRunning(false);
    }
  }

  async function handleRerunSource(source: FusionSource) {
    if (!query.trim()) return;
    setRun((current) => current && {
      ...current,
      source_results: {
        ...current.source_results,
        [source]: { source, status: "running", started_at: new Date().toISOString() }
      }
    });
    const result = await runSingleSource(source, query.trim(), selectedSources);
    setRun((current) => current && {
      ...current,
      source_results: { ...current.source_results, [source]: result },
      raw_bundle: { ...current.raw_bundle, [source]: result.data ?? result.error }
    });
  }

  function toggleSource(source: FusionSource) {
    setSelectedSources((current) =>
      current.includes(source) ? current.filter((item) => item !== source) : [...current, source]
    );
  }

  function clearInvestigation() {
    setRun(null);
    setError(null);
    setActiveTab("Overview");
  }

  const summary = getSummary(run);

  return (
    <section className="fusion-page">
      <div className="page-title">
        <div>
          <h1>Fusion Dashboard</h1>
          <p>One query, parallel source collection, normalized evidence, and consolidated analyst intelligence.</p>
        </div>
        <div className="status-pill">
          <Activity size={16} />
          {run?.status ?? "idle"}
        </div>
      </div>

      <div className="control-bar">
        <label className="search-field">
          <Search size={18} />
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Enter IOC, ATT&CK ID, CVE, domain, URL, IP, hash, or threat query"
            onKeyDown={(event) => {
              if (event.key === "Enter") void handleRunFullFusion();
            }}
          />
        </label>
        <div className="detected-type">
          <span>Auto type</span>
          <strong>{displayIndicatorType(run?.query_type ?? "unknown")}</strong>
        </div>
        <button className="primary-button" type="button" onClick={handleRunFullFusion} disabled={isRunning}>
          {isRunning ? <RefreshCw className="spin" size={18} /> : <Play size={18} />}
          Run Full Fusion
        </button>
        <button className="secondary-button" type="button" onClick={clearInvestigation}>
          <RotateCcw size={18} />
          Reset
        </button>
      </div>

      <div className="source-selector" aria-label="Source selection">
        {defaultSources.map((source) => (
          <label key={source} className="source-checkbox">
            <input
              type="checkbox"
              checked={selectedSources.includes(source)}
              onChange={() => toggleSource(source)}
            />
            <span>{sourceLabel(source)}</span>
          </label>
        ))}
      </div>

      {error && <ErrorPanel message={error} />}

      <FusionSummaryCards run={run} summary={summary} isRunning={isRunning} />
      <LlmMergePanel merge={run?.llm_merge ?? null} score={summary.riskScore} />

      <div className="tabbar" role="tablist">
        {tabs.map((tab) => (
          <button
            key={tab}
            className={activeTab === tab ? "active" : ""}
            type="button"
            role="tab"
            onClick={() => setActiveTab(tab)}
          >
            {tab}
          </button>
        ))}
      </div>

      {activeTab === "Overview" && (
        <div className="overview-grid">
          <SourceAgreementPanel run={run} />
          <MiniCharts run={run} />
          <RecommendedActions merge={run?.llm_merge ?? null} />
        </div>
      )}

      {activeTab === "Source Results" && (
        <SourceResultGrid
          run={run}
          detectedType={displayIndicatorType(detectedType)}
          onRerun={(source) => void handleRerunSource(source)}
        />
      )}

      {activeTab === "Unified Evidence" && <UnifiedEvidenceTable evidence={run?.evidence ?? []} />}
      {activeTab === "Timeline" && <TimelinePanel run={run} />}
      {activeTab === "Graph" && <GraphPanel run={run} />}
      {activeTab === "Raw Bundle" && <RawJsonBundleViewer bundle={run?.raw_bundle ?? {}} />}
      {activeTab === "Report" && <ReportPreview run={run} />}
    </section>
  );
}

function FusionSummaryCards({ run, summary, isRunning }: { run: FusionRun | null; summary: Summary; isRunning: boolean }) {
  const cards = [
    { label: "Final Verdict", value: summary.verdict, icon: verdictIcon(summary.verdict), tone: summary.verdict },
    { label: "Risk Score", value: `${summary.riskScore} / 100`, icon: <BarChart3 size={18} />, tone: riskTone(summary.riskScore) },
    { label: "Confidence", value: summary.confidence, icon: <ShieldCheck size={18} />, tone: "neutral" },
    { label: "Sources Queried", value: String(summary.sourcesQueried), icon: <Network size={18} />, tone: "neutral" },
    { label: "Sources Matched", value: `${summary.sourcesMatched} / ${summary.sourcesQueried}`, icon: <CheckCircle2 size={18} />, tone: "clean" },
    { label: "Evidence Items", value: String(summary.evidenceCount), icon: <Database size={18} />, tone: "neutral" },
    { label: "MITRE Techniques", value: String(summary.mitreCount), icon: <GitBranch size={18} />, tone: "suspicious" },
    { label: "Last Scan", value: run?.completed_at ? new Date(run.completed_at).toLocaleTimeString() : isRunning ? "Running" : "Not run", icon: <TimerReset size={18} />, tone: "neutral" }
  ];

  return (
    <div className="summary-grid">
      {cards.map((card) => (
        <article className={`kpi-card tone-${card.tone}`} key={card.label}>
          <div className="kpi-icon">{card.icon}</div>
          <span>{card.label}</span>
          <strong>{card.value}</strong>
        </article>
      ))}
    </div>
  );
}

function LlmMergePanel({ merge, score }: { merge: LlmFusionMerge | null; score: number }) {
  return (
    <section className="llm-panel" id="report">
      <div className="panel-heading">
        <div>
          <h2>Consolidated Intelligence</h2>
          <p>LLM-generated analysis based on retrieved evidence. Verify before operational action.</p>
        </div>
        <span className={`risk-badge ${riskTone(score)}`}>{riskLabel(score)}</span>
      </div>
      <div className="llm-grid">
        <article>
          <h3>Verdict</h3>
          <strong>{merge?.final_verdict ?? "Awaiting fusion run"}</strong>
          <p>{merge?.likely_threat_context ?? "Run full fusion to collect evidence and generate a consolidated explanation."}</p>
        </article>
        <article>
          <h3>Evidence Merge</h3>
          <List items={merge?.evidence_summary ?? ["No LLM evidence summary available yet."]} />
        </article>
        <article>
          <h3>Recommended Actions</h3>
          <List items={merge?.recommended_actions ?? ["Run source collection, then validate the merged result."]} />
        </article>
      </div>
    </section>
  );
}

function SourceResultGrid({
  run,
  detectedType,
  onRerun
}: {
  run: FusionRun | null;
  detectedType: string;
  onRerun: (source: FusionSource) => void;
}) {
  return (
    <div className="source-grid" id="source-results">
      {sourceOrder.map((source) => (
        <SourceCard
          key={source}
          source={source}
          detectedType={detectedType}
          result={run?.source_results[source]}
          onRerun={onRerun}
        />
      ))}
    </div>
  );
}

function SourceCard({
  source,
  result,
  detectedType,
  onRerun
}: {
  source: FusionSource;
  result?: FusionSourceResult;
  detectedType: string;
  onRerun: (source: FusionSource) => void;
}) {
  return (
    <article className="source-card">
      <div className="source-card-header">
        <div>
          <h3>{sourceLabel(source)}</h3>
          <SourceBadge status={result?.status ?? "idle"} />
        </div>
        <button className="icon-button" type="button" title={`Rerun ${sourceLabel(source)}`} onClick={() => onRerun(source)}>
          <RefreshCw size={17} />
        </button>
      </div>
      <IndividualSourceControls source={source} detectedType={detectedType} />
      <dl className="source-facts">
        {sourceFacts(source, result).map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{String(value ?? "N/A")}</dd>
          </div>
        ))}
      </dl>
      <details>
        <summary>Open Raw JSON</summary>
        <pre>{JSON.stringify(result?.data ?? result?.error ?? {}, null, 2)}</pre>
      </details>
    </article>
  );
}

function IndividualSourceControls({ source, detectedType }: { source: FusionSource; detectedType: string }) {
  if (source === "abuseipdb") {
    return (
      <div className="inline-controls">
        <select aria-label="AbuseIPDB operation" defaultValue="check">
          <option>check</option>
          <option>reports</option>
          <option>blacklist</option>
          <option>check-block</option>
        </select>
      </div>
    );
  }
  if (source === "urlhaus") {
    return (
      <div className="inline-controls">
        <select aria-label="URLhaus operation" defaultValue="url">
          <option>url</option>
          <option>host</option>
          <option>hash</option>
          <option>tag</option>
          <option>signature</option>
          <option>recent_urls</option>
          <option>recent_payloads</option>
        </select>
      </div>
    );
  }
  if (source === "mitre") {
    return (
      <div className="inline-controls">
        <input aria-label="MITRE type" defaultValue={detectedType} />
        <input aria-label="MITRE limit" defaultValue="20" />
      </div>
    );
  }
  if (source === "llm") {
    return (
      <div className="inline-controls">
        <select aria-label="LLM prompt template" defaultValue="fusion">
          <option value="fusion">Fusion merge</option>
          <option value="report">Analyst report</option>
        </select>
      </div>
    );
  }
  return <div className="inline-controls"><span>Default scan profile</span></div>;
}

function UnifiedEvidenceTable({ evidence }: { evidence: FusionEvidence[] }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Source</th>
            <th>Verdict</th>
            <th>Severity</th>
            <th>Confidence</th>
            <th>Title</th>
            <th>Summary</th>
            <th>Observed At</th>
            <th>Tags</th>
          </tr>
        </thead>
        <tbody>
          {evidence.length === 0 ? (
            <tr><td colSpan={8}>No normalized evidence yet.</td></tr>
          ) : evidence.map((item) => (
            <tr key={item.evidence_id}>
              <td>{sourceLabel(item.source)}</td>
              <td><span className={`risk-badge ${item.verdict}`}>{item.verdict}</span></td>
              <td>{item.severity}</td>
              <td>{item.confidence ?? "N/A"}</td>
              <td>{item.title}</td>
              <td>{item.summary}</td>
              <td>{item.observed_at ?? "N/A"}</td>
              <td>{item.tags.join(", ") || "N/A"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function TimelinePanel({ run }: { run: FusionRun | null }) {
  const events = [
    run?.started_at && ["Investigation started", run.started_at],
    run?.completed_at && ["Investigation completed", run.completed_at],
    ...(run?.evidence ?? []).map((item) => [item.title, item.observed_at ?? "No observed timestamp"])
  ].filter(Boolean) as string[][];

  return (
    <div className="timeline">
      {events.length === 0 ? <p>No timeline events yet.</p> : events.map(([label, time], index) => (
        <article key={`${label}-${index}`}>
          <span />
          <div>
            <strong>{label}</strong>
            <p>{time}</p>
          </div>
        </article>
      ))}
    </div>
  );
}

function GraphPanel({ run }: { run: FusionRun | null }) {
  const nodes = [
    { id: "query", position: { x: 0, y: 80 }, data: { label: run?.query ?? "Queried IOC" } },
    ...(run?.evidence ?? []).map((item, index) => ({
      id: item.evidence_id,
      position: { x: 280, y: index * 90 },
      data: { label: `${sourceLabel(item.source)}: ${item.verdict}` }
    }))
  ];
  const edges = (run?.evidence ?? []).map((item) => ({
    id: `query-${item.evidence_id}`,
    source: "query",
    target: item.evidence_id,
    label: item.mitre_attack_ids?.length ? "mapped_to" : "seen_in"
  }));

  return (
    <div className="graph-panel">
      <ReactFlow nodes={nodes} edges={edges} fitView>
        <Background />
        <Controls />
      </ReactFlow>
    </div>
  );
}

function RawJsonBundleViewer({ bundle }: { bundle: Record<string, unknown> }) {
  return (
    <section className="raw-viewer">
      <div className="panel-heading">
        <h2>Raw JSON Bundle</h2>
        <FileJson size={20} />
      </div>
      <pre>{JSON.stringify(bundle, null, 2)}</pre>
    </section>
  );
}

function ReportPreview({ run }: { run: FusionRun | null }) {
  const report = run?.llm_merge?.analyst_report_markdown || "No analyst report generated yet.";
  return (
    <section className="report-preview">
      <div className="panel-heading">
        <h2>Export Preview</h2>
        <div className="button-row">
          <button className="secondary-button" type="button" onClick={() => void navigator.clipboard.writeText(report)}>
            <Clipboard size={17} />
            Copy Markdown
          </button>
          <button className="secondary-button" type="button" onClick={() => void navigator.clipboard.writeText(JSON.stringify(run, null, 2))}>
            <FileText size={17} />
            Export JSON
          </button>
        </div>
      </div>
      <pre>{report}</pre>
    </section>
  );
}

function SourceAgreementPanel({ run }: { run: FusionRun | null }) {
  const results = Object.values(run?.source_results ?? {});
  const failed = results.filter((item) => item.status === "failed").map((item) => sourceLabel(item.source));
  const clean = (run?.evidence ?? []).filter((item) => item.verdict === "clean").map((item) => sourceLabel(item.source));
  const malicious = (run?.evidence ?? []).filter((item) => ["malicious", "suspicious"].includes(item.verdict)).map((item) => sourceLabel(item.source));
  return (
    <article className="panel">
      <h2>Source Agreement</h2>
      <InfoLine label="Confirming risk" value={malicious.join(", ") || "None yet"} />
      <InfoLine label="Clean or unknown" value={clean.join(", ") || "None yet"} />
      <InfoLine label="Failed" value={failed.join(", ") || "None"} />
      <InfoLine label="Conflicts" value={run?.llm_merge?.source_conflicts.length ? `${run.llm_merge.source_conflicts.length} noted` : "None noted"} />
    </article>
  );
}

function MiniCharts({ run }: { run: FusionRun | null }) {
  const evidence = run?.evidence ?? [];
  const counts = {
    malicious: evidence.filter((item) => item.verdict === "malicious").length,
    suspicious: evidence.filter((item) => item.verdict === "suspicious").length,
    clean: evidence.filter((item) => item.verdict === "clean").length,
    unknown: evidence.filter((item) => item.verdict === "unknown").length
  };
  const total = Math.max(evidence.length, 1);
  return (
    <article className="panel">
      <h2>Evidence Distribution</h2>
      {Object.entries(counts).map(([label, count]) => (
        <div className="bar-row" key={label}>
          <span>{label}</span>
          <div><i style={{ width: `${(count / total) * 100}%` }} /></div>
          <strong>{count}</strong>
        </div>
      ))}
    </article>
  );
}

function RecommendedActions({ merge }: { merge: LlmFusionMerge | null }) {
  return (
    <article className="panel">
      <h2>Next Actions</h2>
      <List items={merge?.recommended_actions ?? ["Collect source data.", "Review raw evidence.", "Generate consolidated intelligence."]} />
    </article>
  );
}

function ErrorPanel({ message }: { message: string }) {
  return (
    <div className="error-panel">
      <AlertTriangle size={18} />
      {message}
    </div>
  );
}

function SourceBadge({ status }: { status: FusionSourceResult["status"] }) {
  const icon = status === "success" ? <CheckCircle2 size={15} /> : status === "failed" ? <XCircle size={15} /> : <Activity size={15} />;
  return <span className={`source-badge ${status}`}>{icon}{status}</span>;
}

function List({ items }: { items: string[] }) {
  return <ul>{items.map((item, index) => <li key={`${item}-${index}`}>{item}</li>)}</ul>;
}

function InfoLine({ label, value }: { label: string; value: string }) {
  return <p className="info-line"><span>{label}</span><strong>{value}</strong></p>;
}

type Summary = ReturnType<typeof getSummary>;

function getSummary(run: FusionRun | null) {
  const evidence = run?.evidence ?? [];
  const sources = Object.values(run?.source_results ?? {});
  const riskScore = run?.llm_merge?.risk_score ?? run?.provisional_score ?? 0;
  const verdict = run?.llm_merge?.final_verdict ?? verdictFromScore(riskScore);
  return {
    verdict,
    riskScore,
    confidence: run?.llm_merge?.confidence ?? "Provisional",
    sourcesQueried: sources.filter((item) => item.status !== "skipped").length,
    sourcesMatched: evidence.filter((item) => item.source_status === "success" && item.verdict !== "unknown").length,
    evidenceCount: evidence.length,
    mitreCount: new Set(evidence.flatMap((item) => item.mitre_attack_ids ?? [])).size
  };
}

function verdictFromScore(score: number) {
  if (score >= 76) return "malicious";
  if (score >= 51) return "suspicious";
  if (score <= 20) return "clean";
  return "unknown";
}

function riskLabel(score: number) {
  if (score >= 76) return "Critical";
  if (score >= 51) return "High";
  if (score >= 21) return "Medium";
  return "Low";
}

function riskTone(score: number) {
  if (score >= 76) return "malicious";
  if (score >= 51) return "suspicious";
  if (score >= 21) return "medium";
  return "clean";
}

function verdictIcon(verdict: string) {
  if (verdict === "malicious") return <ShieldAlert size={18} />;
  if (verdict === "suspicious") return <AlertTriangle size={18} />;
  return <ShieldCheck size={18} />;
}

function sourceFacts(source: FusionSource, result?: FusionSourceResult): [string, unknown][] {
  const data = (result?.data ?? {}) as Record<string, unknown>;
  const base: [string, unknown][] = [
    ["Status", result?.status ?? "idle"],
    ["Duration", result?.duration_ms ? `${result.duration_ms} ms` : "N/A"]
  ];
  if (source === "virustotal") return [...base, ["Found", result?.status === "success"], ["Reputation", data.reputation], ["Malicious", deep(data, "data.attributes.last_analysis_stats.malicious") ?? data.malicious]];
  if (source === "abuseipdb") return [...base, ["Abuse confidence", deep(data, "data.abuseConfidenceScore") ?? data.abuseConfidenceScore], ["Country", deep(data, "data.countryCode")], ["ISP", deep(data, "data.isp")]];
  if (source === "urlhaus") return [...base, ["Query status", data.query_status], ["Threat", data.threat], ["Signature", data.signature]];
  if (source === "mitre") return [...base, ["Results", Array.isArray(data.results) ? data.results.length : "N/A"], ["Object type", data.type], ["Domain", data.domain]];
  if (source === "internal_indicators") return [...base, ["Matched indicators", Array.isArray(data.matches) ? data.matches.length : 0], ["Global confidence", data.confidence ?? "N/A"]];
  if (source === "otx_misp") return [...base, ["Sources", Array.isArray(data.sources) ? data.sources.length : 0], ["Mapping status", data.mocked ? "planned" : "available"]];
  return [...base, ["Provider", data.provider ?? "configured backend"], ["Model", data.model ?? "N/A"]];
}

function deep(record: Record<string, unknown>, path: string) {
  return path.split(".").reduce<unknown>((current, key) => {
    if (current && typeof current === "object" && key in current) {
      return (current as Record<string, unknown>)[key];
    }
    return undefined;
  }, record);
}
