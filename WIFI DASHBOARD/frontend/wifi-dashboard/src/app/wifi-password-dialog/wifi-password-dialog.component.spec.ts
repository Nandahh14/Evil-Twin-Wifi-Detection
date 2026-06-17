import { ComponentFixture, TestBed } from '@angular/core/testing';

import { WifiPasswordDialogComponent } from './wifi-password-dialog.component';

describe('WifiPasswordDialogComponent', () => {
  let component: WifiPasswordDialogComponent;
  let fixture: ComponentFixture<WifiPasswordDialogComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [WifiPasswordDialogComponent]
    })
    .compileComponents();
    
    fixture = TestBed.createComponent(WifiPasswordDialogComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });
});
