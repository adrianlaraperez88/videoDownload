import { CommonModule } from '@angular/common';
import { Component, EventEmitter, OnInit, Output } from '@angular/core';
import { DownloadJob, ShareItem, SharesListResponse } from '../../core/models/saas.models';
import { SaasApiService } from '../../core/services/saas-api.service';
import { formatBytes, formatEpoch, getPlatformMeta } from '../../core/utils/format';

@Component({
  selector: 'app-sharing-hub',
  standalone: true,
  imports: [CommonModule],
  template: `
    <!-- Share Quota Banner -->
    <div class="glass-card">
      <div class="card-header" style="margin-bottom: 10px;">
        <div>
          <h2 class="card-title">Shared Downloads Hub</h2>
          <p class="card-subtitle">
            Collaborate securely across tenants. Recipients can preview and download shared MP4s without exposing host paths or deleting owner files.
          </p>
        </div>
        <button type="button" class="btn btn-sm" (click)="loadShares()" [disabled]="loading">
          {{ loading ? 'Refreshing...' : 'Refresh Shares' }}
        </button>
      </div>

      @if (bannerMsg) {
        <div
          class="alert-banner"
          [class.alert-error]="bannerType === 'error'"
          [class.alert-success]="bannerType === 'success'"
          style="margin-bottom: 12px;"
        >
          <span>{{ bannerMsg }}</span>
        </div>
      }

      <div class="grid-3">
        <div class="kpi-card">
          <span class="kpi-label">Active Outbound Shares</span>
          <div class="kpi-value">
            {{ sharesData?.quota?.used ?? 0 }}
            <span class="muted" style="font-size: 14px; font-weight: 500;">
              / {{ sharesData?.quota?.max ?? 0 }}
            </span>
          </div>
          <div class="kpi-sub">Active shares counted against your Agent Type limit</div>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Max Recipients / Download</span>
          <div class="kpi-value">{{ sharesData?.quota?.max_recipients_per_download ?? 0 }}</div>
          <div class="kpi-sub">Simultaneous active recipients allowed per video</div>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Shared With Me Inbox</span>
          <div class="kpi-value">{{ sharesData?.inbound?.length ?? 0 }}</div>
          <div class="kpi-sub">Active videos shared with your account</div>
        </div>
      </div>
    </div>

    <!-- Shared With Me Inbox -->
    <div class="glass-card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Shared With Me Inbox ({{ sharesData?.inbound?.length ?? 0 }})</h2>
          <p class="card-subtitle">
            Stream in-browser or save a copy of files peers have shared with you.
          </p>
        </div>
      </div>

      @if (!sharesData || sharesData.inbound.length === 0) {
        <p class="muted" style="margin: 6px 0;">No active downloads have been shared with you yet.</p>
      } @else {
        <div class="grid-2">
          @for (item of sharesData.inbound; track item.share_id) {
            <div
              style="padding: 14px; border-radius: 12px; background: rgba(2, 6, 23, 0.56); border: 1px solid rgba(148, 163, 184, 0.14); display: flex; flex-direction: column; gap: 10px;"
            >
              <div style="display: flex; justify-content: space-between; align-items: start; gap: 10px;">
                <div>
                  <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                    <span
                      class="badge"
                      [style.color]="getPlatformMeta(item.platform).color"
                      [style.background]="getPlatformMeta(item.platform).bgColor"
                      [style.borderColor]="getPlatformMeta(item.platform).borderColor"
                    >
                      {{ getPlatformMeta(item.platform).label }}
                    </span>
                    <strong>{{ item.job_title || item.file_name || item.job_id }}</strong>
                  </div>
                  <div class="muted" style="font-size: 12px; margin-top: 4px;">
                    From <strong>{{ item.owner_display_name || item.owner_username }}</strong>
                    (&#64;{{ item.owner_username }}) · {{ formatBytes(item.file_size_bytes) }}
                  </div>
                </div>
                <span class="badge badge-emerald">Shared</span>
              </div>

              @if (item.note) {
                <div style="padding: 8px 10px; border-radius: 8px; background: rgba(99, 102, 241, 0.1); font-size: 12px;">
                  "{{ item.note }}"
                </div>
              }

              <div class="muted" style="font-size: 12px;">
                Shared: {{ formatEpoch(item.created_at) }} ·
                Expires: {{ item.expires_at ? formatEpoch(item.expires_at) : 'Never' }}
              </div>

              <div class="row-actions">
                <button
                  type="button"
                  class="btn btn-sm btn-primary"
                  (click)="previewInbound(item)"
                >
                  Preview Video
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  (click)="downloadInbound(item)"
                >
                  Download MP4
                </button>
              </div>
            </div>
          }
        </div>
      }
    </div>

    <!-- My Outbound Shares Table -->
    <div class="glass-card">
      <div class="card-header">
        <div>
          <h2 class="card-title">My Outbound Shares ({{ sharesData?.outbound?.length ?? 0 }})</h2>
          <p class="card-subtitle">
            Track recipient access counts and revoke access instantly at any time.
          </p>
        </div>
      </div>

      @if (!sharesData || sharesData.outbound.length === 0) {
        <p class="muted" style="margin: 6px 0;">
          You have not shared any downloads yet. Use "Share with User" on any completed job in your Workspace.
        </p>
      } @else {
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Download</th>
                <th>Recipient</th>
                <th>Views / Downloads</th>
                <th>Expires</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              @for (s of sharesData.outbound; track s.share_id) {
                <tr>
                  <td>
                    <div style="display: flex; align-items: center; gap: 8px;">
                      <span
                        class="badge"
                        [style.color]="getPlatformMeta(s.platform).color"
                        [style.background]="getPlatformMeta(s.platform).bgColor"
                        [style.borderColor]="getPlatformMeta(s.platform).borderColor"
                      >
                        {{ getPlatformMeta(s.platform).label }}
                      </span>
                      <div>
                        <div><strong>{{ s.job_title || s.file_name || s.job_id }}</strong></div>
                        <div class="muted" style="font-size: 11px;">{{ formatBytes(s.file_size_bytes) }}</div>
                      </div>
                    </div>
                  </td>
                  <td>
                    <div><strong>{{ s.recipient_display_name }}</strong></div>
                    <div class="muted mono" style="font-size: 11px;">&#64;{{ s.recipient_username }}</div>
                  </td>
                  <td><strong>{{ s.access_count }}</strong></td>
                  <td class="muted">{{ s.expires_at ? formatEpoch(s.expires_at) : 'Never' }}</td>
                  <td>
                    @if (s.is_revoked) {
                      <span class="badge badge-rose">Revoked</span>
                    } @else if (s.is_expired) {
                      <span class="badge badge-amber">Expired</span>
                    } @else {
                      <span class="badge badge-emerald">Active</span>
                    }
                  </td>
                  <td>
                    @if (!s.is_revoked && !s.is_expired) {
                      <button
                        type="button"
                        class="btn btn-sm btn-danger"
                        (click)="revoke(s)"
                      >
                        Revoke Access
                      </button>
                    } @else {
                      <span class="muted">—</span>
                    }
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      }
    </div>
  `,
})
export class SharingHubComponent implements OnInit {
  @Output() previewJob = new EventEmitter<DownloadJob>();
  @Output() sharesChanged = new EventEmitter<void>();

  sharesData: SharesListResponse | null = null;
  loading = false;
  bannerMsg = '';
  bannerType: 'success' | 'error' = 'success';

  readonly formatBytes = formatBytes;
  readonly formatEpoch = formatEpoch;
  readonly getPlatformMeta = getPlatformMeta;

  constructor(private readonly api: SaasApiService) {}

  async ngOnInit(): Promise<void> {
    await this.loadShares();
  }

  async loadShares(): Promise<void> {
    this.loading = true;
    try {
      this.sharesData = await this.api.getShares();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Unable to load shared downloads');
    } finally {
      this.loading = false;
    }
  }

  previewInbound(item: ShareItem): void {
    const pseudoJob: DownloadJob = {
      job_id: item.job_id,
      url: '',
      platform: item.platform,
      title: item.job_title,
      status: 'completed',
      total_bytes: item.file_size_bytes,
      downloaded_bytes: item.file_size_bytes,
      progress_percent: 100,
      speed_bps: 0,
      eta_seconds: 0,
      threads_allocated: 1,
      output_path: null,
      file_name: item.file_name,
      sha256: item.sha256 ?? null,
      error_message: null,
      segments: [],
      created_at: item.created_at,
      updated_at: item.created_at,
    };
    this.previewJob.emit(pseudoJob);
  }

  async downloadInbound(item: ShareItem): Promise<void> {
    try {
      const blob = await this.api.fetchJobFileBlob(item.job_id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = item.file_name || `${item.job_id}.mp4`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to download shared video');
    }
  }

  async revoke(share: ShareItem): Promise<void> {
    try {
      await this.api.revokeShare(share.share_id);
      this.bannerType = 'success';
      this.bannerMsg = `Revoked share access for @${share.recipient_username}.`;
      await this.loadShares();
      this.sharesChanged.emit();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to revoke share');
    }
  }
}
