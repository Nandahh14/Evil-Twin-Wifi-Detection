// ─── Enums / Verdicts ─────────────────────────────────────────────────────────

export type Verdict = 'ROGUE' | 'LEGITIMATE';
export type ThreatLevel = 'HIGH' | 'MEDIUM' | 'CAUTION' | 'LOW';

// ─── Wi-Fi Network (from /scan) ───────────────────────────────────────────────

export interface WifiNetwork {
  ssid: string;
  bssid: string;
  signal: number;
  auth: string;
  strength: 'Excellent' | 'Good' | 'Weak';
  risk: number | null;
  verdict: Verdict | null;
  /** Number of APs seen broadcasting this SSID (populated by scanner). */
  ap_count: number;
}

// ─── Connection Status (from /status) ─────────────────────────────────────────

export interface WifiStatus {
  ssid: string | null;
  bssid: string | null;
  signal: number | null;
  speed: string | null;
}

// ─── Feature Result (inside RiskAnalysis.features) ───────────────────────────

export interface FeatureResult {
  score: number;
  weight: number;
  detail: string;
  label: string;
  /** Raw data — shape varies per feature (see below). */
  data: FeatureData;
}

/** Union of all possible data shapes returned by feature functions. */
export type FeatureData =
  | number // bssid (observation count), rssi (std), dhcp (rtt)
  | string[] // dns details, tls details
  | OsData // os fingerprint
  | BaselineContributions // f7 baseline deviation
  | MultiAPData // f8 multi-AP correlation
  | null;

// ─── OS Fingerprint data ──────────────────────────────────────────────────────

export interface OsData {
  avg_ttl: number;
  std_ttl: number;
  inferred_os: string;
}

// ─── f7: Adaptive Baseline ────────────────────────────────────────────────────

export interface WelfordStats {
  samples: number;
  mean: number;
  std: number;
  trained: boolean;
}

export interface BaselineMetricDetail {
  label: string;
  value: number | null;
  baseline: WelfordStats;
  zscore: number | null;
  score: number | null;
  status: 'normal' | 'anomalous' | 'learning' | 'no_data';
}

/**
 * Keyed by metric name: rssi_signal, dhcp_rtt, dns_anomaly, os_ttl.
 */
export type BaselineContributions = Record<string, BaselineMetricDetail>;

/**
 * Returned by GET /baseline/:ssid — the full learned profile.
 */
export interface BaselineProfile {
  ssid: string;
  metrics: {
    rssi_signal: WelfordStats;
    dhcp_rtt: WelfordStats;
    dns_anomaly: WelfordStats;
    os_ttl: WelfordStats;
  };
  known_bssids: string[];
}

// ─── f8: Multi-AP Correlation ─────────────────────────────────────────────────

export interface APSnapshot {
  bssid: string;
  first_seen: string;
  last_seen: string;
  observations: number;
  mean_rssi: number | null;
  mean_dhcp_rtt: number | null;
  mean_os_ttl: number | null;
  inferred_os: string | null;
  mean_dns_score: number | null;
  mean_tls_score: number | null;
}

export interface DivergenceDimension {
  label: string;
  values: (number | string)[];
  score: number;
  flagged: boolean;
  /** Only present for numeric spread dimensions. */
  spread?: number;
  iqr?: number;
  median?: number;
  std?: number;
  unique?: number;
}

export interface MultiAPData {
  ap_count: number;
  bssids: APSnapshot[];
  divergences: Record<string, DivergenceDimension>;
  status: 'analyzed' | 'single_ap' | 'no_data';
  note?: string;
}

export interface MultiAPDetail {
  ssid: string;
  divergence_score: number;
  detail: MultiAPData;
}

// ─── Full Risk Analysis (from /analyze/:ssid) ─────────────────────────────────

export interface RiskAnalysis {
  ssid: string;
  risk_score: number;
  threshold: number;
  verdict: Verdict;
  threat_level: ThreatLevel;
  features: RiskFeatures;
  weights: Record<string, number>;
  analysis_time: number;
  timestamp: string;

  /** Convenience summaries populated by the backend. */
  baseline_summary: {
    trained_metrics: number;
    total_metrics: number;
    rssi_samples: number;
  };
  multi_ap_summary: {
    ap_count: number;
    status: 'analyzed' | 'single_ap' | 'no_data';
  };
}

export interface RiskFeatures {
  bssid: FeatureResult;
  rssi: FeatureResult;
  dhcp: FeatureResult;
  dns: FeatureResult;
  tls: FeatureResult;
  os: FeatureResult;
  /** f7 — Adaptive Baseline Deviation */
  baseline: FeatureResult;
  /** f8 — Multi-AP SSID Correlation */
  multi_ap: FeatureResult;
}

// ─── Feature Metadata (for UI display) ───────────────────────────────────────

export interface FeatureMeta {
  icon: string;
  label: string;
  description: string;
}
