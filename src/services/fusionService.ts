import {
  FusionEvidence,
  FusionInput,
  FusionRun,
  FusionSource,
  FusionSourceResult,
  FusionTask,
  IndicatorType,
  LlmFusionMerge
} from "../types/fusion";
import { abuseIpdbApi, healthApi, llmApi, mitreApi, urlhausApi, virusTotalApi } from "../api/sources";
import { detectIndicatorType, extractHost } from "../utils/detection";
import {
  buildUrlhausPayload,
  mapToVirusTotalType,
  shouldQueryAbuseIpdb,
  shouldQueryInternalIndicators,
  shouldQueryMitre,
  shouldQueryUrlhaus,
  shouldQueryVirusTotal
} from "./fusionRules";

type TaskResult = {
  source: FusionSource;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  data: unknown;
};

type TaskFailure = {
  source: FusionSource;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  error: unknown;
};

const LLM_PROMPT_MAX_LENGTH = 12000;
const LLM_PROMPT_HEADROOM = 400;
const unavailableBackendSources: Partial<Record<FusionSource, string>> = {
  internal_indicators: "No /indicators endpoint is present in the current backend OpenAPI schema.",
  otx_misp: "No OTX/MISP provenance endpoint is present in the current backend OpenAPI schema."
};

export async function runFusionInvestigation(input: FusionInput): Promise<FusionRun> {
  const startedAt = new Date().toISOString();
  const detectedType = detectIndicatorType(input.value);
  const tasks = buildFusionTasks(input, detectedType);

  const settled = await Promise.allSettled(
    tasks.map(async (task): Promise<TaskResult> => {
      const taskStarted = performance.now();
      const started_at = new Date().toISOString();
      try {
        const data = await task.run();
        return {
          source: task.source,
          started_at,
          completed_at: new Date().toISOString(),
          duration_ms: Math.round(performance.now() - taskStarted),
          data
        };
      } catch (error) {
        throw {
          source: task.source,
          started_at,
          completed_at: new Date().toISOString(),
          duration_ms: Math.round(performance.now() - taskStarted),
          error
        } satisfies TaskFailure;
      }
    })
  );

  const sourceResults = normalizeSourceResults(settled, input.selectedSources, tasks);
  const evidence = normalizeFusionResults(sourceResults, input.value, detectedType);
  const provisionalScore = calculateProvisionalRiskScore(sourceResults, evidence);
  let llmMerge: LlmFusionMerge | null = null;

  if (input.selectedSources.includes("llm")) {
    const llmStarted = performance.now();
    try {
      const llmRaw = await llmApi.generate({ prompt: buildFusionMergePrompt(evidence, sourceResults) });
      llmMerge = parseLlmMerge(llmRaw, provisionalScore);
      sourceResults.llm = {
        source: "llm",
        status: "success",
        started_at: new Date(Date.now() - Math.round(performance.now() - llmStarted)).toISOString(),
        completed_at: new Date().toISOString(),
        duration_ms: Math.round(performance.now() - llmStarted),
        data: llmRaw
      };
    } catch (error) {
      sourceResults.llm = {
        source: "llm",
        status: "failed",
        completed_at: new Date().toISOString(),
        duration_ms: Math.round(performance.now() - llmStarted),
        error: error instanceof Error ? error.message : error
      };
    }
  }

  const completedAt = new Date().toISOString();
  const failedCount = Object.values(sourceResults).filter((result) => result.status === "failed").length;
  const successCount = Object.values(sourceResults).filter((result) => result.status === "success").length;

  return {
    fusion_id: crypto.randomUUID(),
    query: input.value,
    query_type: detectedType,
    status: failedCount === 0 ? "success" : successCount > 0 ? "partial_success" : "failed",
    started_at: startedAt,
    completed_at: completedAt,
    selected_sources: input.selectedSources,
    source_results: sourceResults,
    evidence,
    provisional_score: llmMerge?.risk_score ?? provisionalScore,
    llm_merge: llmMerge,
    raw_bundle: Object.fromEntries(Object.entries(sourceResults).map(([source, result]) => [source, result.data ?? result.error]))
  };
}

export async function runSingleSource(source: FusionSource, value: string, selectedSources: FusionSource[]) {
  const type = detectIndicatorType(value);
  const task = buildFusionTasks({ value, selectedSources: [source] }, type).find((item) => item.source === source);
  if (!task) {
    return {
      source,
      status: "skipped",
      data: { message: "Source is not applicable for this input type." }
    } satisfies FusionSourceResult;
  }
  const started = performance.now();
  try {
    return {
      source,
      status: "success",
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
      duration_ms: Math.round(performance.now() - started),
      data: await task.run()
    } satisfies FusionSourceResult;
  } catch (error) {
    return {
      source,
      status: "failed",
      completed_at: new Date().toISOString(),
      duration_ms: Math.round(performance.now() - started),
      error: error instanceof Error ? error.message : error
    } satisfies FusionSourceResult;
  }
}

function buildFusionTasks(input: FusionInput, detectedType: IndicatorType): FusionTask[] {
  const tasks: FusionTask[] = [];
  const selected = new Set(input.selectedSources);

  if (selected.has("health")) {
    tasks.push({ source: "health", run: () => healthApi.getHealth() });
  }
  if (selected.has("internal_indicators") && shouldQueryInternalIndicators(detectedType)) {
    // The current OpenAPI schema does not expose /indicators yet.
  }
  if (selected.has("otx_misp")) {
    // The current OpenAPI schema does not expose OTX/MISP provenance yet.
  }
  if (selected.has("virustotal") && shouldQueryVirusTotal(detectedType)) {
    tasks.push({
      source: "virustotal",
      run: () => virusTotalApi.scanPulse({ pulse: input.value, indicator_type: mapToVirusTotalType(detectedType) })
    });
  }
  if (selected.has("abuseipdb") && shouldQueryAbuseIpdb(detectedType)) {
    tasks.push({
      source: "abuseipdb",
      run: () =>
        abuseIpdbApi.check({
          operation: "check",
          ip: detectedType === "url" ? extractHost(input.value) : input.value,
          max_age_days: 90,
          verbose: true
        })
    });
  }
  if (selected.has("urlhaus") && shouldQueryUrlhaus(detectedType)) {
    tasks.push({ source: "urlhaus", run: () => urlhausApi.query(buildUrlhausPayload(input.value, detectedType)) });
  }
  if (selected.has("mitre") && shouldQueryMitre(detectedType, input.value)) {
    tasks.push({ source: "mitre", run: () => mitreApi.search({ q: input.value, limit: 20 }) });
  }

  return tasks;
}

function normalizeSourceResults(
  settled: PromiseSettledResult<TaskResult>[],
  selectedSources: FusionSource[],
  tasks: FusionTask[]
): Record<string, FusionSourceResult> {
  const taskSources = new Set(tasks.map((task) => task.source));
  const results: Record<string, FusionSourceResult> = {};

  selectedSources.forEach((source) => {
    if (source === "llm") return;
    if (!taskSources.has(source)) {
      results[source] = {
        source,
        status: "skipped",
        data: { reason: skippedReason(source) }
      };
    }
  });

  settled.forEach((result) => {
    if (result.status === "fulfilled") {
      results[result.value.source] = {
        source: result.value.source,
        status: hasNoData(result.value.data) ? "no_data" : "success",
        started_at: result.value.started_at,
        completed_at: result.value.completed_at,
        duration_ms: result.value.duration_ms,
        data: result.value.data
      };
    } else {
      const failure = normalizeTaskFailure(result.reason, tasks, results);
      results[failure.source] = {
        source: failure.source,
        status: "failed",
        started_at: failure.started_at,
        completed_at: failure.completed_at,
        duration_ms: failure.duration_ms,
        error: failure.error instanceof Error ? failure.error.message : failure.error
      };
    }
  });

  return results;
}

function skippedReason(source: FusionSource) {
  return unavailableBackendSources[source] ?? "Not applicable for this input type or disabled by routing matrix.";
}

function normalizeTaskFailure(
  reason: unknown,
  tasks: FusionTask[],
  existing: Record<string, FusionSourceResult>
): TaskFailure {
  if (reason && typeof reason === "object" && "source" in reason) {
    return reason as TaskFailure;
  }

  return {
    source: tasks.find((task) => !existing[task.source])?.source ?? "health",
    started_at: new Date().toISOString(),
    completed_at: new Date().toISOString(),
    duration_ms: 0,
    error: reason
  };
}

function hasNoData(data: unknown) {
  if (!data) return true;
  if (Array.isArray(data)) return data.length === 0;
  if (typeof data === "object") {
    const record = data as Record<string, unknown>;
    if (record.mocked) return true;
    if (record.endpoint_available === false) return true;
    if (record.found === false) return true;
    if (record.query_status === "no_results") return true;
    if (Array.isArray(record.data)) return record.data.length === 0;
  }
  return false;
}

export function normalizeFusionResults(
  sourceResults: Record<string, FusionSourceResult>,
  value: string,
  detectedType: IndicatorType
): FusionEvidence[] {
  return Object.values(sourceResults)
    .filter((result) => result.source !== "health" && result.source !== "llm")
    .map((result) => {
      const verdict = inferVerdict(result);
      return {
        evidence_id: `${result.source}-${crypto.randomUUID()}`,
        source: result.source as FusionEvidence["source"],
        source_status: result.status === "success" ? "success" : result.status === "failed" ? "failed" : "no_data",
        indicator_value: value,
        indicator_type: detectedType,
        verdict,
        confidence: inferConfidence(result),
        severity: severityFromVerdict(verdict, inferConfidence(result)),
        title: buildEvidenceTitle(result),
        summary: buildEvidenceSummary(result),
        observed_at: inferObservedAt(result.data),
        external_link: inferExternalLink(result.data),
        tags: inferTags(result.data),
        mitre_attack_ids: inferMitreIds(result.data),
        raw: result.data ?? result.error
      };
    });
}

export function calculateProvisionalRiskScore(
  sourceResults: Record<string, FusionSourceResult>,
  evidence: FusionEvidence[]
) {
  let score = 0;
  const vt = sourceResults.virustotal?.data as Record<string, unknown> | undefined;
  const abuse = sourceResults.abuseipdb?.data as Record<string, unknown> | undefined;
  const urlhaus = sourceResults.urlhaus?.data as Record<string, unknown> | undefined;

  if (numberAt(vt, ["malicious", "last_analysis_stats.malicious", "data.attributes.last_analysis_stats.malicious"]) > 0) score += 35;
  if (numberAt(vt, ["suspicious", "last_analysis_stats.suspicious", "data.attributes.last_analysis_stats.suspicious"]) > 0) score += 15;
  if (sourceResults.virustotal?.status === "success") score += 10;
  const abuseScore = numberAt(abuse, ["abuseConfidenceScore", "data.abuseConfidenceScore"]);
  if (abuseScore >= 75) score += 35;
  else if (abuseScore >= 25) score += 15;
  if ((urlhaus?.query_status ?? urlhaus?.status) === "ok") score += 30;
  if (sourceResults.internal_indicators?.status === "success" && !isMockedResult(sourceResults.internal_indicators.data)) score += 25;
  if (sourceResults.otx_misp?.status === "success" && !isMockedResult(sourceResults.otx_misp.data)) score += 15;
  if (sourceResults.mitre?.status === "success") score += 10;

  const matchedSources = new Set(evidence.filter((item) => item.verdict !== "unknown" && item.source_status === "success").map((item) => item.source));
  if (matchedSources.size > 1) score += 20;
  return Math.min(score, 100);
}

export function buildFusionMergePrompt(evidence: FusionEvidence[], sourceResults: Record<string, FusionSourceResult>) {
  const compactBundle = JSON.stringify(
    {
      evidence: evidence.map(compactEvidenceForLlm),
      source_results: Object.fromEntries(
        Object.entries(sourceResults).map(([source, result]) => [
          source,
          {
            source: result.source,
            status: result.status,
            duration_ms: result.duration_ms,
            data_summary: summarizeRawForLlm(result.data),
            error: result.error
          }
        ])
      )
    },
    null,
    2
  );

  const instructions = `You are a SOC threat intelligence fusion assistant.

Use only the evidence provided below.
Do not invent facts.
Do not claim a source confirms something unless it appears in the source result.
Separate evidence-backed findings from analyst inference.

Return JSON with:
1. final_verdict
2. risk_score
3. confidence
4. evidence_summary
5. source_agreement
6. source_conflicts
7. mitre_mapping
8. likely_threat_context
9. recommended_actions
10. open_questions
11. analyst_report_markdown

Evidence bundle:
`;

  const maxBundleLength = LLM_PROMPT_MAX_LENGTH - instructions.length - LLM_PROMPT_HEADROOM;
  const trimmedBundle =
    compactBundle.length > maxBundleLength
      ? `${compactBundle.slice(0, Math.max(0, maxBundleLength))}\n...TRUNCATED_TO_RESPECT_BACKEND_PROMPT_LIMIT`
      : compactBundle;

  return `${instructions}${trimmedBundle}`;
}

function parseLlmMerge(raw: unknown, fallbackScore: number): LlmFusionMerge {
  const responseText =
    raw && typeof raw === "object" && "text" in raw && typeof (raw as { text?: unknown }).text === "string"
      ? (raw as { text: string }).text
      : null;
  const payload = responseText ?? (typeof raw === "string" ? raw : JSON.stringify(raw));
  const maybeJson = payload.match(/\{[\s\S]*\}/)?.[0] ?? payload;
  try {
    const parsed = JSON.parse(maybeJson) as Partial<LlmFusionMerge>;
    return {
      final_verdict: parsed.final_verdict ?? "unknown",
      risk_score: parsed.risk_score ?? fallbackScore,
      confidence: parsed.confidence ?? "low",
      evidence_summary: parsed.evidence_summary ?? [],
      source_agreement: parsed.source_agreement ?? { agreeing_sources: [], explanation: "No agreement returned." },
      source_conflicts: parsed.source_conflicts ?? [],
      mitre_mapping: parsed.mitre_mapping ?? [],
      likely_threat_context: parsed.likely_threat_context ?? "No threat context returned.",
      recommended_actions: parsed.recommended_actions ?? [],
      open_questions: parsed.open_questions ?? [],
      analyst_report_markdown: parsed.analyst_report_markdown ?? ""
    };
  } catch {
    return {
      final_verdict: "unknown",
      risk_score: fallbackScore,
      confidence: "low",
      evidence_summary: [payload.slice(0, 600)],
      source_agreement: { agreeing_sources: [], explanation: "LLM response was not valid JSON." },
      source_conflicts: [],
      mitre_mapping: [],
      likely_threat_context: "Review raw LLM output.",
      recommended_actions: ["Verify source evidence manually."],
      open_questions: ["Why did the LLM return non-JSON output?"],
      analyst_report_markdown: payload
    };
  }
}

function inferVerdict(result: FusionSourceResult): FusionEvidence["verdict"] {
  if (result.status === "failed" || result.status === "skipped" || result.status === "no_data") return "unknown";
  const data = result.data as Record<string, unknown> | undefined;
  if (numberAt(data, ["malicious", "last_analysis_stats.malicious", "data.attributes.last_analysis_stats.malicious"]) > 0) return "malicious";
  if (numberAt(data, ["suspicious", "last_analysis_stats.suspicious", "data.attributes.last_analysis_stats.suspicious"]) > 0) return "suspicious";
  const abuseScore = numberAt(data, ["abuseConfidenceScore", "data.abuseConfidenceScore"]);
  if (abuseScore >= 75) return "malicious";
  if (abuseScore >= 25) return "suspicious";
  if ((data?.query_status ?? data?.status) === "ok") return "malicious";
  if (result.status === "success") return "clean";
  return "unknown";
}

function isMockedResult(data: unknown) {
  return Boolean(data && typeof data === "object" && (data as Record<string, unknown>).mocked);
}

function compactEvidenceForLlm(item: FusionEvidence) {
  return {
    source: item.source,
    source_status: item.source_status,
    indicator_value: item.indicator_value,
    indicator_type: item.indicator_type,
    verdict: item.verdict,
    confidence: item.confidence,
    severity: item.severity,
    title: item.title,
    summary: item.summary,
    observed_at: item.observed_at,
    external_link: item.external_link,
    tags: item.tags,
    mitre_attack_ids: item.mitre_attack_ids
  };
}

function summarizeRawForLlm(data: unknown) {
  if (!data) return null;
  if (isMockedResult(data)) {
    return {
      mocked: true,
      message: (data as Record<string, unknown>).message
    };
  }
  const json = JSON.stringify(data);
  return json.length > 1200 ? `${json.slice(0, 1200)}...TRUNCATED` : data;
}

function inferConfidence(result: FusionSourceResult) {
  const data = result.data as Record<string, unknown> | undefined;
  const abuseScore = numberAt(data, ["abuseConfidenceScore", "data.abuseConfidenceScore"]);
  if (abuseScore > 0) return abuseScore;
  if (result.status === "success") return 70;
  if (result.status === "no_data") return 35;
  return null;
}

function severityFromVerdict(verdict: FusionEvidence["verdict"], confidence: number | null): FusionEvidence["severity"] {
  if (verdict === "malicious" && (confidence ?? 0) >= 75) return "critical";
  if (verdict === "malicious") return "high";
  if (verdict === "suspicious") return "medium";
  if (verdict === "clean") return "low";
  return "unknown";
}

function buildEvidenceTitle(result: FusionSourceResult) {
  return `${result.source} ${result.status}`;
}

function buildEvidenceSummary(result: FusionSourceResult) {
  if (result.status === "failed") return `Source failed: ${String(result.error ?? "Unknown error")}`;
  if (result.status === "skipped") return "Source skipped by routing matrix.";
  if (result.status === "no_data") return "Source returned no matching data.";
  return "Source returned data for this investigation.";
}

function inferObservedAt(data: unknown) {
  const record = data as Record<string, unknown> | undefined;
  return stringAt(record, ["last_analysis_date", "lastReportedAt", "data.lastReportedAt", "modified", "timestamp"]);
}

function inferExternalLink(data: unknown) {
  const record = data as Record<string, unknown> | undefined;
  return stringAt(record, ["permalink", "link", "url", "data.links.self"]);
}

function inferTags(data: unknown): string[] {
  const record = data as Record<string, unknown> | undefined;
  const value = getPath(record, "tags") ?? getPath(record, "data.attributes.tags");
  return Array.isArray(value) ? value.map(String).slice(0, 8) : [];
}

function inferMitreIds(data: unknown): string[] {
  const text = JSON.stringify(data ?? {});
  return [...text.matchAll(/T\d{4}(?:\.\d{3})?/g)].map((match) => match[0]).slice(0, 8);
}

function stringAt(record: Record<string, unknown> | undefined, paths: string[]) {
  for (const path of paths) {
    const value = getPath(record, path);
    if (typeof value === "string") return value;
    if (typeof value === "number") return new Date(value * 1000).toISOString();
  }
  return null;
}

function numberAt(record: Record<string, unknown> | undefined, paths: string[]) {
  for (const path of paths) {
    const value = getPath(record, path);
    if (typeof value === "number") return value;
  }
  return 0;
}

function getPath(record: Record<string, unknown> | undefined, path: string): unknown {
  return path.split(".").reduce<unknown>((current, key) => {
    if (current && typeof current === "object" && key in current) {
      return (current as Record<string, unknown>)[key];
    }
    return undefined;
  }, record);
}
