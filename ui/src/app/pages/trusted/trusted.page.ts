import { Component } from '@angular/core';
import { ShellService } from '../../services/shell.service';

@Component({
  selector: 'app-trusted',
  templateUrl: './trusted.page.html',
  styleUrls: ['./trusted.page.scss']
})
export class TrustedPage {
  loading = false;
  busyId = '';
  actionError = '';
  pending: any[] = [];
  phone: any;
  ionViewWillEnter(): void { void this.refresh(); }
  async decide(entry:any, move:boolean): Promise<void> {
    if (move && !window.confirm('Move this file into quarantine?\n' + entry.path)) return;
    this.busyId = entry.id;
    this.actionError = '';
    try { await this.shell.decide(entry.id,move); await this.refresh(); }
    catch (error:any) { this.actionError = error.message; }
    finally { this.busyId = ''; }
  }

  constructor(private shell: ShellService) { void this.refresh(); }
  async refresh(): Promise<void> {
    if (this.loading) return;
    this.loading = true;
    try {
      this.pending = await this.shell.pending();
      this.phone = await this.shell.phone();
    } catch (error:any) {
      this.actionError = error.message;
    } finally {
      this.loading = false;
    }
  }
}
