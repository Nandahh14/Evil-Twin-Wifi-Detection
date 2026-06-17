import { environment } from '../environment/environment.local';
import { FeatureMeta } from '../models/wifi.model';
import { FeatureKey, StrengthClass, RiskClass } from './wifi.enum';

const BASE = environment.apiBaseUrl;

export const API_ENDPOINTS = {
  scan: `${BASE}/scan`,
  status: `${BASE}/status`,
  profiles: `${BASE}/profiles`,
  connect: `${BASE}/connect`,
  disconnect: `${BASE}/disconnect`,
  forget: `${BASE}/forget`,
  analyze: (ssid: string) => `${BASE}/analyze/${encodeURIComponent(ssid)}`,
  analyzeConnected: `${BASE}/analyze-connected`,
} as const;

// ─── Polling ──────────────────────────────────────────────────────────────────

export const POLL_INTERVAL_MS = 8_000;
export const NOTIFICATION_DURATION = 3_500;
export const CONNECT_DELAY_MS = 3_000;

// ─── Risk Scoring ─────────────────────────────────────────────────────────────

// Classification threshold
export const RISK_THRESHOLD = 0.45;

// Feature weights — must sum to 1.0.
// Order: wTLS > wOS > wDNS > wBaseline > wMultiAP > wDHCP > wBSSID > wRSSI
export const FEATURE_WEIGHTS: Record<FeatureKey, number> = {
  tls: 0.26,
  os: 0.21,
  dns: 0.17,
  baseline: 0.12, // f7 — adaptive learned baseline deviation
  multi_ap: 0.1, // f8 — cross-AP inconsistency
  dhcp: 0.07,
  bssid: 0.04,
  rssi: 0.03,
};

// Feature order for display — highest weight first
export const FEATURE_KEYS: FeatureKey[] = [
  'tls',
  'os',
  'dns',
  'baseline',
  'multi_ap',
  'dhcp',
  'bssid',
  'rssi',
];

//  Display metadata for each behavioral feature
export const FEATURE_META: Record<FeatureKey, FeatureMeta> = {
  tls: { icon: '🔐', label: 'TLS', description: 'TLS Certificate Integrity' },
  os: { icon: '🖥️', label: 'OS', description: 'Gateway OS Fingerprint' },
  dns: { icon: '🌐', label: 'DNS', description: 'DNS Resolution Consistency' },
  baseline: {
    icon: '📊',
    label: 'Baseline',
    description: 'Adaptive Baseline Deviation',
  },
  multi_ap: {
    icon: '🗼',
    label: 'Multi-AP',
    description: 'Multi-AP SSID Correlation',
  },
  dhcp: { icon: '⏱️', label: 'DHCP', description: 'DHCP Response Timing' },
  bssid: { icon: '📡', label: 'BSSID', description: 'BSSID Stability' },
  rssi: { icon: '📶', label: 'RSSI', description: 'Signal Strength Entropy' },
};

// ─── Signal Strength ──────────────────────────────────────────────────────────

export const SIGNAL_THRESHOLDS = {
  excellent: 75,
  good: 50,
  fair: 25,
} as const;

export function getStrengthClass(signal: number): StrengthClass {
  if (signal > SIGNAL_THRESHOLDS.excellent) return StrengthClass.Excellent;
  if (signal > SIGNAL_THRESHOLDS.good) return StrengthClass.Good;
  if (signal > SIGNAL_THRESHOLDS.fair) return StrengthClass.Fair;
  return StrengthClass.Weak;
}

export function getActiveBars(signal: number): number {
  if (signal > SIGNAL_THRESHOLDS.excellent) return 4;
  if (signal > SIGNAL_THRESHOLDS.good) return 3;
  if (signal > SIGNAL_THRESHOLDS.fair) return 2;
  return 1;
}

// ─── Risk Classification ──────────────────────────────────────────────────────

export const RISK_THRESHOLDS = {
  danger: 70,
  warning: 40,
} as const;

export function getRiskClass(scorePercent: number): RiskClass {
  if (scorePercent >= RISK_THRESHOLDS.danger) return RiskClass.Danger;
  if (scorePercent >= RISK_THRESHOLDS.warning) return RiskClass.Warning;
  return RiskClass.Safe;
}

export function toPercent(score: number): number {
  return Math.round(score * 100);
}
