import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import {
  WifiNetwork,
  WifiStatus,
  RiskAnalysis,
  BaselineProfile,
  MultiAPDetail,
} from '../models/wifi.model';

@Injectable({ providedIn: 'root' })
export class WifiService {
  private base = 'http://127.0.0.1:5000';

  constructor(private http: HttpClient) {}

  scanWifi(): Observable<WifiNetwork[]> {
    return this.http.get<WifiNetwork[]>(`${this.base}/scan`);
  }

  getStatus(): Observable<WifiStatus> {
    return this.http.get<WifiStatus>(`${this.base}/status`);
  }

  getSavedProfiles(): Observable<string[]> {
    return this.http.get<string[]>(`${this.base}/profiles`);
  }

  analyzeNetwork(ssid: string): Observable<RiskAnalysis> {
    return this.http.get<RiskAnalysis>(
      `${this.base}/analyze/${encodeURIComponent(ssid)}`,
    );
  }

  analyzeConnected(): Observable<RiskAnalysis> {
    return this.http.get<RiskAnalysis>(`${this.base}/analyze-connected`);
  }

  /**
   * Fetches the learned baseline profile for a given SSID.
   * Returns null-like 404 if not yet established.
   */
  getBaseline(ssid: string): Observable<BaselineProfile> {
    return this.http.get<BaselineProfile>(
      `${this.base}/baseline/${encodeURIComponent(ssid)}`,
    );
  }

  /**
   * Resets the learned baseline for a given SSID.
   */
  resetBaseline(ssid: string): Observable<{ status: string; ssid: string }> {
    return this.http.delete<{ status: string; ssid: string }>(
      `${this.base}/baseline/${encodeURIComponent(ssid)}`,
    );
  }

  /**
   * Fetches multi-AP divergence detail for a given SSID.
   */
  getMultiAP(ssid: string): Observable<MultiAPDetail> {
    return this.http.get<MultiAPDetail>(
      `${this.base}/multi-ap/${encodeURIComponent(ssid)}`,
    );
  }

  /**
   * Fetches a summary of all SSIDs tracked by the multi-AP correlator.
   */
  getAllMultiAP(): Observable<
    {
      ssid: string;
      ap_count: number;
      divergence_score: number;
      status: string;
    }[]
  > {
    return this.http.get<
      {
        ssid: string;
        ap_count: number;
        divergence_score: number;
        status: string;
      }[]
    >(`${this.base}/multi-ap`);
  }

  connectWifi(ssid: string, password: string): Observable<any> {
    return this.http.post(`${this.base}/connect`, { ssid, password });
  }

  disconnect(): Observable<any> {
    return this.http.post(`${this.base}/disconnect`, {});
  }

  forgetNetwork(ssid: string): Observable<any> {
    return this.http.post(`${this.base}/forget`, { ssid });
  }
}
