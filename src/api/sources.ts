import { apiRequest } from "./client";
export const healthApi = {
  getHealth: () => apiRequest("/health")
};

export const mitreApi = {
  status: () => apiRequest("/mitre/status"),
  search: (params: { q: string; limit?: number; object_type?: string; domain?: string }) =>
    apiRequest("/mitre/search", { query: params }),
  object: (params: { id: string }) => apiRequest("/mitre/object", { query: params })
};

export const llmApi = {
  generate: (body: { prompt: string }) => apiRequest("/llm/generate", { method: "POST", body })
};

export const virusTotalApi = {
  scanPulse: (body: { pulse: string; indicator_type: string }) =>
    apiRequest("/virustotal/scan-pulse", { method: "POST", body }),
  scanPulseBatch: (body: { pulses: string[]; indicator_type?: string }) =>
    apiRequest("/virustotal/scan-pulse/batch", { method: "POST", body })
};

export const abuseIpdbApi = {
  check: (params: { ip: string; operation?: string; max_age_days?: number; verbose?: boolean }) =>
    apiRequest("/abuseipdb", {
      query: {
        operation: params.operation ?? "check",
        ip: params.ip,
        max_age_days: params.max_age_days ?? 90,
        verbose: params.verbose ?? true
      }
    }),
  post: (body: unknown) => apiRequest("/abuseipdb", { method: "POST", body })
};

export const urlhausApi = {
  query: (body: unknown) => apiRequest("/urlhaus", { method: "POST", body }),
  get: (query: Record<string, string>) => apiRequest("/urlhaus", { query })
};
