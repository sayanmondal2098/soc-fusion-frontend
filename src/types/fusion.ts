export type IndicatorType =
  | "ipv4"
  | "ipv6"
  | "domain"
  | "url"
  | "hash"
  | "email"
  | "cve"
  | "mitre_attack_id"
  | "free_text"
  | "unknown";

export type FusionSource =
  | "health"
  | "internal_indicators"
  | "otx_misp"
  | "mitre"
  | "virustotal"
  | "abuseipdb"
  | "urlhaus"
  | "llm";

export type FusionRunStatus = "idle" | "running" | "partial_success" | "success" | "failed";

export type SourceStatus = "idle" | "running" | "success" | "failed" | "no_data" | "skipped";

export type FusionInput = {
  value: string;
  selectedSources: FusionSource[];
};

export type FusionEvidence = {
  evidence_id: string;
  source: Exclude<FusionSource, "health">;
  source_status: "success" | "failed" | "no_data" | "partial";
  indicator_value: string;
  indicator_type: string;
  verdict: "malicious" | "suspicious" | "clean" | "unknown";
  confidence: number | null;
  severity: "critical" | "high" | "medium" | "low" | "unknown";
  title: string;
  summary: string;
  observed_at?: string | null;
  external_link?: string | null;
  tags: string[];
  mitre_attack_ids?: string[];
  raw: unknown;
};

export type FusionSourceResult = {
  source: FusionSource;
  status: SourceStatus;
  started_at?: string;
  completed_at?: string;
  duration_ms?: number;
  data?: unknown;
  error?: unknown;
};

export type LlmFusionMerge = {
  final_verdict: "malicious" | "suspicious" | "clean" | "unknown";
  risk_score: number;
  confidence: "high" | "medium" | "low";
  evidence_summary: string[];
  source_agreement: {
    agreeing_sources: string[];
    explanation: string;
  };
  source_conflicts: {
    source: string;
    conflict: string;
    impact: string;
  }[];
  mitre_mapping: {
    attack_id?: string;
    technique_name?: string;
    tactic?: string;
    confidence: "high" | "medium" | "low";
    reason: string;
  }[];
  likely_threat_context: string;
  recommended_actions: string[];
  open_questions: string[];
  analyst_report_markdown: string;
};

export type FusionRun = {
  fusion_id: string;
  query: string;
  query_type: IndicatorType;
  status: FusionRunStatus;
  started_at: string;
  completed_at?: string | null;
  selected_sources: FusionSource[];
  source_results: Record<string, FusionSourceResult>;
  evidence: FusionEvidence[];
  provisional_score: number;
  llm_merge?: LlmFusionMerge | null;
  raw_bundle: Record<string, unknown>;
};

export type FusionTask = {
  source: FusionSource;
  run: () => Promise<unknown>;
};
