import { Component, Inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { MAT_DIALOG_DATA, MatDialogRef, MatDialogModule } from '@angular/material/dialog';

@Component({
  standalone: true,
  imports: [CommonModule, FormsModule, MatDialogModule],
  templateUrl: './wifi-password-dialog.component.html',
  styleUrls: ['./wifi-password-dialog.component.scss']
})
export class WifiPasswordDialogComponent {
  password = '';
  showPassword = false;
  isOpen = false;

  constructor(
    public dialogRef: MatDialogRef<WifiPasswordDialogComponent>,
    @Inject(MAT_DIALOG_DATA) public data: { ssid: string; auth: string }
  ) {
    setTimeout(() => this.isOpen = true, 10);
  }

  get isPasswordRequired(): boolean {
    return !this.data.auth?.toLowerCase().includes('open');
  }

  connect() {
    if (this.isPasswordRequired && !this.password.trim()) return;
    this.dialogRef.close(this.password);
  }

  cancel() {
    this.dialogRef.close(undefined);
  }

  onKeydown(e: KeyboardEvent) {
    if (e.key === 'Enter') this.connect();
    if (e.key === 'Escape') this.cancel();
  }
}