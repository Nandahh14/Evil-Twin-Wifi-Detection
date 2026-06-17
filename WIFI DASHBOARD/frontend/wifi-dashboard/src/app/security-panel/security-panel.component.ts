import {
  Component,
  Input,
  Output,
  EventEmitter,
  OnChanges,
} from '@angular/core';
import { CommonModule } from '@angular/common';

import { WifiService } from '../services/wifi.service';
import {
  FEATURE_KEYS,
  FEATURE_META,
  toPercent,
  getRiskClass,
} from '../configs/wifi.config';
import { FeatureKey, RiskClass } from '../configs/wifi.enum';
import {
  RiskAnalysis,
  FeatureMeta,
  FeatureResult,
  OsData,
  BaselineContributions,
  BaselineMetricDetail,
  MultiAPData,
  APSnapshot,
  DivergenceDimension,
} from '../models/wifi.model';

@Component({
  selector: 'app-security-panel',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './security-panel.component.html',
  styleUrl: './security-panel.component.scss',
})
export class SecurityPanelComponent implements OnChanges {
  @Input() ssid: string | null = null;
  @Input() visible = false;
  @Output() closed = new EventEmitter<void>();

  analysis: RiskAnalysis | null = null;
  isAnalyzing = false;
  error: string | null = null;
  animateIn = false;

  // From config — no local duplication
  readonly featureOrder: FeatureKey[] = FEATURE_KEYS;
  readonly featureMeta: Record<FeatureKey, FeatureMeta> = FEATURE_META;

  constructor(private wifiService: WifiService) {}

  ngOnChanges(): void {
    if (this.visible && this.ssid) {
      this.runAnalysis();
      setTimeout(() => (this.animateIn = true), 10);
    } else {
      this.animateIn = false;
    }
  }

  runAnalysis(): void {
    if (!this.ssid) return;
    this.isAnalyzing = true;
    this.analysis = null;
    this.error = null;

    this.wifiService.analyzeNetwork(this.ssid).subscribe({
      next: (data) => {
        this.analysis = data;
        this.isAnalyzing = false;
      },
      error: () => {
        this.error = 'Analysis failed. Make sure Flask backend is running.';
        this.isAnalyzing = false;
      },
    });
  }

  /**
   * Resets the learned baseline for this SSID and immediately re-runs analysis
   * so the UI reflects the cleared state.
   */
  resetBaseline(): void {
    if (!this.ssid) return;
    this.wifiService.resetBaseline(this.ssid).subscribe({
      next: () => this.runAnalysis(),
      error: () => {},
    });
  }

  close(): void {
    this.animateIn = false;
    setTimeout(() => this.closed.emit(), 300);
  }

  // ─── Feature helpers ──────────────────────────────────────────────────────

  featureKeys(): FeatureKey[] {
    return this.featureOrder.filter((k) => !!this.analysis?.features[k]);
  }

  private getFeature(key: FeatureKey): FeatureResult | null {
    return this.analysis?.features[key] ?? null;
  }

  getFeatureScore(key: FeatureKey): number {
    return toPercent(this.getFeature(key)?.score ?? 0);
  }

  getWeightPercent(key: FeatureKey): number {
    return toPercent(this.getFeature(key)?.weight ?? 0);
  }

  getFeatureDetail(key: FeatureKey): string {
    return this.getFeature(key)?.detail ?? '';
  }

  getFeatureContribution(key: FeatureKey): number {
    const f = this.getFeature(key);
    return f ? toPercent(f.score * f.weight) : 0;
  }

  getRiskPercent(): number {
    return toPercent(this.analysis?.risk_score ?? 0);
  }

  getThresholdPercent(): number {
    return toPercent(this.analysis?.threshold ?? 0.45);
  }

  scoreClass(scorePercent: number): RiskClass {
    return getRiskClass(scorePercent);
  }

  verdictClass(): string {
    if (!this.analysis) return '';
    if (this.analysis.verdict === 'ROGUE') return 'rogue';
    return this.analysis.threat_level === 'CAUTION' ? 'caution' : 'safe';
  }

  // ─── Existing feature data helpers ───────────────────────────────────────

  getDnsDetails(): string[] {
    const data = this.analysis?.features.dns?.data;
    return Array.isArray(data) ? data : [];
  }

  getTlsDetails(): string[] {
    const data = this.analysis?.features.tls?.data;
    return Array.isArray(data) ? data : [];
  }

  getOsData(): OsData | null {
    const data = this.analysis?.features.os?.data;
    return data && !Array.isArray(data) && typeof data === 'object'
      ? (data as OsData)
      : null;
  }

  // ─── f7: Adaptive Baseline helpers ───────────────────────────────────────

  /**
   * Returns the per-metric baseline contributions from f7.
   * Each entry describes how the current observation compares to the learned baseline.
   */
  getBaselineContributions(): { key: string; detail: BaselineMetricDetail }[] {
    const data = this.analysis?.features['baseline']?.data;
    if (!data || Array.isArray(data) || typeof data !== 'object') return [];
    const contributions = data as BaselineContributions;
    return Object.entries(contributions).map(([key, detail]) => ({
      key,
      detail,
    }));
  }

  /**
   * Returns training progress as a percentage (0–100).
   */
  getBaselineTrainingProgress(): number {
    const s = this.analysis?.baseline_summary;
    if (!s || s.total_metrics === 0) return 0;
    return Math.round((s.trained_metrics / s.total_metrics) * 100);
  }

  /**
   * Returns how many RSSI samples have been collected toward the baseline.
   */
  getBaselineRssiSamples(): number {
    return this.analysis?.baseline_summary?.rssi_samples ?? 0;
  }

  /**
   * Returns the overall baseline training status label.
   */
  getBaselineStatus(): 'learning' | 'partial' | 'trained' {
    const s = this.analysis?.baseline_summary;
    if (!s) return 'learning';
    if (s.trained_metrics === 0) return 'learning';
    if (s.trained_metrics < s.total_metrics) return 'partial';
    return 'trained';
  }

  /**
   * Returns a CSS class for a baseline metric status.
   */
  baselineMetricClass(detail: BaselineMetricDetail): string {
    switch (detail.status) {
      case 'anomalous':
        return 'anomalous';
      case 'normal':
        return 'normal';
      default:
        return 'learning';
    }
  }

  // ─── f8: Multi-AP helpers ─────────────────────────────────────────────────

  /**
   * Returns the full multi-AP data object, if available.
   */
  getMultiAPData(): MultiAPData | null {
    const data = this.analysis?.features['multi_ap']?.data;
    if (!data || Array.isArray(data) || typeof data !== 'object') return null;
    return data as MultiAPData;
  }

  /**
   * Returns the list of AP snapshots for this SSID.
   */
  getAPSnapshots(): APSnapshot[] {
    return this.getMultiAPData()?.bssids ?? [];
  }

  /**
   * Returns the divergence dimensions as a flat array for *ngFor.
   */
  getDivergenceDimensions(): { key: string; dim: DivergenceDimension }[] {
    const divergences = this.getMultiAPData()?.divergences ?? {};
    return Object.entries(divergences).map(([key, dim]) => ({ key, dim }));
  }

  /**
   * Returns the number of flagged divergence dimensions.
   */
  getFlaggedDivergenceCount(): number {
    return this.getDivergenceDimensions().filter((d) => d.dim.flagged).length;
  }

  /**
   * Returns true when there are multiple APs and at least one divergence was analyzed.
   */
  hasMultiAPData(): boolean {
    const d = this.getMultiAPData();
    return !!d && d.status === 'analyzed';
  }

  /**
   * Returns the multi-AP status label for display.
   */
  getMultiAPStatusLabel(): string {
    const d = this.getMultiAPData();
    if (!d) return 'No data';
    switch (d.status) {
      case 'analyzed':
        return `${d.ap_count} APs detected`;
      case 'single_ap':
        return 'Single AP (correlation N/A)';
      default:
        return 'No APs observed yet';
    }
  }
}
