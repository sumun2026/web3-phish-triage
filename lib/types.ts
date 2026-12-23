export type Severity = "SAFE" | "WARN" | "HIGH_RISK";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  detail: string;
}

export interface ScanResult {
  inputUrl: string;
  finalUrl: string;
  status: number;
  score: number;
  redirectChain: string[];
  findings: Finding[];
  checkedAt: string;
  markdownReport: string;
}

export interface ScanErrorBody {
  error: string;
}
