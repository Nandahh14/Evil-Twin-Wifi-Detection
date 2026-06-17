export type Verdict = 'ROGUE' | 'LEGITIMATE';
export type ThreatLevel = 'HIGH' | 'MEDIUM' | 'CAUTION' | 'LOW';
export type WifiStrength = 'Excellent' | 'Good' | 'Weak';
export type FeatureKey =
  | 'tls'
  | 'os'
  | 'dns'
  | 'dhcp'
  | 'bssid'
  | 'rssi'
  | 'baseline'
  | 'multi_ap';
export type AuthType =
  | 'Open'
  | 'WPA'
  | 'WPA-Personal'
  | 'WPA2-Personal'
  | 'WPA2-Enterprise';

export enum StrengthClass {
  Excellent = 'excellent',
  Good = 'good',
  Fair = 'fair',
  Weak = 'weak',
}

export enum RiskClass {
  Safe = 'safe',
  Warning = 'warning',
  Danger = 'danger',
}

export enum VerdictLabel {
  Rogue = 'Potential Evil Twin Detected',
  Legitimate = 'Network Appears Legitimate',
}
