import { Component, OnInit, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { MatDialog, MatDialogModule } from '@angular/material/dialog';

import { WifiPasswordDialogComponent } from '../wifi-password-dialog/wifi-password-dialog.component';
import { SecurityPanelComponent } from '../security-panel/security-panel.component';
import { WifiService } from '../services/wifi.service';
import {
  POLL_INTERVAL_MS,
  CONNECT_DELAY_MS,
  NOTIFICATION_DURATION,
  getStrengthClass,
  getActiveBars,
  getRiskClass,
  toPercent,
} from '../configs/wifi.config';
import { Verdict, StrengthClass, RiskClass } from '../configs/wifi.enum';
import { WifiNetwork, WifiStatus } from '../models/wifi.model';

@Component({
  selector: 'app-wifi-list',
  standalone: true,
  imports: [CommonModule, MatDialogModule, SecurityPanelComponent],
  templateUrl: './wifi-list.component.html',
  styleUrls: ['./wifi-list.component.scss'],
})
export class WifiListComponent implements OnInit, OnDestroy {
  wifiList: WifiNetwork[] = [];
  status: WifiStatus = { ssid: null, bssid: null, signal: null, speed: null };
  savedProfiles: string[] = [];
  isLoading = false;
  isConnecting: string | null = null;
  notification: string | null = null;

  securityPanelSsid: string | null = null;
  securityPanelVisible = false;

  private interval: any;

  constructor(
    private wifiService: WifiService,
    private dialog: MatDialog,
  ) {}

  ngOnInit(): void {
    this.loadAll();
    this.interval = setInterval(() => this.loadAll(), POLL_INTERVAL_MS);
  }

  ngOnDestroy(): void {
    clearInterval(this.interval);
  }

  /**
   * Loads all Wi-Fi related data including available networks,
   * connection status, and saved profiles.
   * Only replaces the network list if results are returned —
   * prevents blanking the UI while the adapter is waking up.
   */
  loadAll(): void {
    this.isLoading = true;

    this.wifiService.scanWifi().subscribe({
      next: (data) => {
        if (data.length > 0) this.wifiList = data;
        this.isLoading = false;
      },
      error: () => {
        this.isLoading = false;
        this.showNotification('Backend not reachable. Is Flask running?');
      },
    });

    this.wifiService.getStatus().subscribe({
      next: (res) => (this.status = res),
      error: () => {},
    });

    this.wifiService.getSavedProfiles().subscribe({
      next: (p) => (this.savedProfiles = p),
      error: () => {},
    });
  }

  /**
   * Opens the security panel for a specific Wi-Fi network.
   * @param ssid  The SSID of the selected network.
   * @param event The DOM event triggering the action.
   */
  openSecurityPanel(ssid: string, event: Event): void {
    event.stopPropagation();
    this.securityPanelSsid = ssid;
    this.securityPanelVisible = true;
  }

  /**
   * Closes the security panel.
   * Triggers a delayed reload to reflect updated risk data.
   */
  closeSecurityPanel(): void {
    this.securityPanelVisible = false;
    setTimeout(() => this.loadAll(), 300);
  }

  /**
   * Handles click on a network card.
   * Skips if already connected/connecting.
   * Connects directly if saved or open; otherwise opens password dialog.
   * @param network The selected Wi-Fi network.
   */
  onCardClick(network: WifiNetwork): void {
    if (this.isConnected(network.ssid) || this.isConnecting === network.ssid)
      return;

    if (
      this.isSaved(network.ssid) ||
      network.auth?.toLowerCase().includes('open')
    ) {
      this.connectDirectly(network.ssid);
      return;
    }

    this.openPasswordDialog(network);
  }

  /**
   * Connects to a saved or open network without a password prompt.
   * @param ssid The SSID to connect to.
   */
  connectDirectly(ssid: string): void {
    this.isConnecting = ssid;
    this.showNotification(`Connecting to ${ssid}…`);
    this.wifiService.connectWifi(ssid, '').subscribe({
      next: () => {
        setTimeout(() => {
          this.isConnecting = null;
          this.loadAll();
        }, CONNECT_DELAY_MS);
      },
      error: () => {
        this.isConnecting = null;
        this.showNotification('Connection failed.');
      },
    });
  }

  /**
   * Opens the password dialog for a secured network.
   * @param network The Wi-Fi network requiring a password.
   */
  openPasswordDialog(network: WifiNetwork): void {
    const ref = this.dialog.open(WifiPasswordDialogComponent, {
      width: '380px',
      panelClass: 'wifi-dialog-panel',
      data: { ssid: network.ssid, auth: network.auth },
    });

    ref.afterClosed().subscribe((password) => {
      if (password !== undefined && password !== null) {
        this.isConnecting = network.ssid;
        this.showNotification(`Connecting to ${network.ssid}…`);
        this.wifiService.connectWifi(network.ssid, password).subscribe({
          next: () => {
            setTimeout(() => {
              this.isConnecting = null;
              this.loadAll();
            }, CONNECT_DELAY_MS);
          },
          error: () => {
            this.isConnecting = null;
            this.showNotification('Connection failed.');
          },
        });
      }
    });
  }

  /**
   * Disconnects from the currently connected network.
   */
  disconnectWifi(): void {
    this.wifiService.disconnect().subscribe({
      next: () => {
        this.showNotification('Disconnected.');
        this.loadAll();
      },
      error: () => {},
    });
  }

  /**
   * Removes a network from saved profiles.
   * @param ssid  The SSID to forget.
   * @param event The DOM event (stopped to prevent card click).
   */
  forgetNetwork(ssid: string, event: Event): void {
    event.stopPropagation();
    this.wifiService.forgetNetwork(ssid).subscribe({
      next: () => {
        this.savedProfiles = this.savedProfiles.filter((p) => p !== ssid);
        this.showNotification(`Forgot "${ssid}"`);
      },
      error: () => {},
    });
  }

  /**
   * Shows a temporary toast notification.
   * @param msg The message to display.
   */
  showNotification(msg: string): void {
    this.notification = msg;
    setTimeout(() => (this.notification = null), NOTIFICATION_DURATION);
  }

  /** Returns true if the given SSID is the currently connected network. */
  isConnected(ssid: string): boolean {
    return !!this.status.ssid && this.status.ssid === ssid;
  }

  /** Returns true if the given SSID has a saved Windows profile. */
  isSaved(ssid: string): boolean {
    return this.savedProfiles.includes(ssid);
  }

  /** Returns true if the given verdict is ROGUE. */
  isRogue(verdict: Verdict | null): boolean {
    return verdict === 'ROGUE';
  }

  getStrengthClass(signal: number): StrengthClass {
    return getStrengthClass(signal);
  }
  getActiveBars(signal: number): number {
    return getActiveBars(signal);
  }
  getRiskClass(verdict: Verdict | null): RiskClass {
    return getRiskClass(verdict === 'ROGUE' ? 100 : 0);
  }
  getRiskPercent(risk: number | null): number {
    return toPercent(risk ?? 0);
  }
}
