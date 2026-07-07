import { IndicatorType } from "../types/fusion";

const ipv4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const ipv6 = /^(([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}|::1)$/;
const hash = /^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/;
const email = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const cve = /^CVE-\d{4}-\d{4,}$/i;
const mitre = /^T\d{4}(?:\.\d{3})?$/i;
const domain = /^(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$/;

export function detectIndicatorType(value: string): IndicatorType {
  const trimmed = value.trim();
  if (!trimmed) return "unknown";
  if (ipv4.test(trimmed)) return "ipv4";
  if (ipv6.test(trimmed)) return "ipv6";
  if (/^https?:\/\//i.test(trimmed)) return "url";
  if (hash.test(trimmed)) return "hash";
  if (email.test(trimmed)) return "email";
  if (cve.test(trimmed)) return "cve";
  if (mitre.test(trimmed)) return "mitre_attack_id";
  if (domain.test(trimmed)) return "domain";
  return trimmed.split(/\s+/).length > 1 ? "free_text" : "unknown";
}

export function displayIndicatorType(type: IndicatorType) {
  return type.replaceAll("_", " ").toUpperCase();
}

export function extractHost(value: string) {
  try {
    return new URL(value).hostname;
  } catch {
    return value;
  }
}
