import { Component } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { WifiListComponent } from './wifi-list/wifi-list.component';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [WifiListComponent],
  templateUrl: './app.component.html',
  styleUrl: './app.component.scss'
})
export class AppComponent {
  title = 'wifi-dashboard';
}
