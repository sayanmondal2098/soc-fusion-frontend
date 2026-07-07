import { FusionSource, IndicatorType } from "../types/fusion";
import { extractHost } from "../utils/detection";

export const defaultSources: FusionSource[] = [
  "health",
  "internal_indicators",
  "otx_misp",
  "mitre",
  "virustotal",
  "abuseipdb",
  "urlhaus",
  "llm"
];

export function shouldQueryVirusTotal(type: IndicatorType) {
  return ["ipv4", "ipv6", "domain", "url", "hash"].includes(type);
}

export function shouldQueryAbuseIpdb(type: IndicatorType) {
  return ["ipv4", "ipv6", "url"].includes(type);
}

export function shouldQueryUrlhaus(type: IndicatorType) {
  return ["ipv4", "ipv6", "domain", "url", "hash", "cve", "free_text", "unknown"].includes(type);
}

export function shouldQueryMitre(type: IndicatorType, value: string) {
  return ["cve", "mitre_attack_id", "free_text", "unknown"].includes(type) || value.includes("attack");
}

export function shouldQueryInternalIndicators(type: IndicatorType) {
  return type !== "unknown" || true;
}

export function mapToVirusTotalType(type: IndicatorType) {
  if (type === "ipv4" || type === "ipv6") return "ip";
  if (type === "hash") return "file";
  return type;
}

export function buildUrlhausPayload(value: string, type: IndicatorType) {
  if (type === "url") return { operation: "url", url: value };
  if (type === "domain") return { operation: "host", host: value };
  if (type === "hash") return { operation: "hash", hash: value };
  if (type === "cve") return { operation: "tag", tag: value };
  return { operation: "host", host: extractHost(value) };
}

export function sourceLabel(source: FusionSource) {
  const labels: Record<FusionSource, string> = {
    health: "Health",
    internal_indicators: "Internal Indicators",
    otx_misp: "OTX/MISP Provenance",
    mitre: "MITRE",
    virustotal: "VirusTotal",
    abuseipdb: "AbuseIPDB",
    urlhaus: "URLhaus",
    llm: "LLM"
  };
  return labels[source];
}
