import { CommonModule } from '@angular/common';
import { Component, EventEmitter, Input, OnChanges, Output, SimpleChanges } from '@angular/core';
import { FormsModule } from '@angular/forms';
import {
  ALL_PLATFORMS,
  DirectoryUser,
  DownloadJob,
  EffectivePolicy,
  JobsResponse,
  QuotaSummary,
} from '../../core/models/saas.models';
import { SaasApiService } from '../../core/services/saas-api.service';
import { formatBytes, formatSpeed, getPlatformMeta } from '../../core/utils/format';

@Component({
  selector: 'app-workspace',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <!-- Entitlement & Quota Banner -->
    <div class="glass-card">
      <div class="card-header" style="margin-bottom: 12px;">
        <div>
          <h2 class="card-title">Agent Entitlements &amp; Live Quota</h2>
          <p class="card-subtitle">
            Plan: <strong>{{ user.agent_type_name }}</strong>
            @if (user.has_custom_overrides) {
              <span class="badge badge-cyan" style="margin-left: 6px;">Custom Overrides Active</span>
            }
          </p>
        </div>
        <div class="row-actions">
          <span class="badge badge-indigo">Max {{ user.max_threads_per_file }} Threads / File</span>
          <span class="badge badge-indigo">{{ user.max_concurrent_jobs }} Concurrent Jobs</span>
          <span class="badge">
            Daily: {{ quota?.daily_downloads_used ?? 0 }} / {{ quota?.max_daily_downloads ?? user.max_daily_downloads }}
          </span>
        </div>
      </div>

      <div class="grid-3" style="margin-bottom: 16px;">
        <div class="kpi-card">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <span class="kpi-label">Storage Quota (Used + Reserved)</span>
            <span class="mono" style="font-size: 12px; font-weight: 700;">
              {{ quota?.storage_percent ?? 0 }}%
            </span>
          </div>
          <div style="font-size: 16px; font-weight: 700;">
            {{ formatBytes(quota?.total_accounted_bytes ?? 0) }}
            <span class="muted" style="font-size: 13px; font-weight: 500;">
              / {{ formatBytes(quota?.max_storage_bytes ?? user.max_storage_bytes) }}
            </span>
          </div>
          <div class="progress-track">
            <div
              class="progress-fill"
              [class.warn]="(quota?.storage_percent ?? 0) >= 85"
              [style.width.%]="quota?.storage_percent ?? 0"
            ></div>
          </div>
          <div class="kpi-sub">
            Used: {{ formatBytes(quota?.used_storage_bytes ?? 0) }} ·
            Reserved: {{ formatBytes(quota?.reserved_storage_bytes ?? 0) }} ·
            Free: {{ formatBytes(quota?.remaining_storage_bytes ?? user.max_storage_bytes) }}
          </div>
        </div>

        <div class="kpi-card">
          <span class="kpi-label">Download Sharing Quota</span>
          <div style="font-size: 20px; font-weight: 800;">
            {{ quota?.active_shared_downloads ?? 0 }}
            <span class="muted" style="font-size: 13px; font-weight: 500;">
              / {{ quota?.max_shared_downloads ?? user.max_shared_downloads }} active shares
            </span>
          </div>
          <div class="kpi-sub">
            Max {{ user.max_recipients_per_download }} recipients per download ·
            {{ quota?.remaining_shared_downloads ?? 0 }} remaining
          </div>
        </div>

        <div class="kpi-card">
          <span class="kpi-label">Live Orchestrator Throughput</span>
          <div style="font-size: 20px; font-weight: 800;">
            {{ formatSpeed(jobsResponse?.stats?.total_speed_bps ?? 0) }}
          </div>
          <div class="kpi-sub">
            Running: {{ jobsResponse?.stats?.running ?? 0 }} ·
            Queued: {{ jobsResponse?.stats?.queued ?? 0 }} ·
            Completed: {{ jobsResponse?.stats?.completed ?? 0 }}
          </div>
        </div>
      </div>

      <div>
        <div class="field-label" style="margin-bottom: 8px;">
          16-Platform Capability Matrix ({{ user.allowed_platforms.length }} / {{ allPlatforms.length }} Unlocked)
        </div>
        <div class="platform-matrix">
          @for (p of allPlatforms; track p.id) {
            @if (isPlatformAllowed(p.id)) {
              <span
                class="platform-pill"
                [style.color]="p.color"
                [style.background]="p.bgColor"
                [style.borderColor]="p.borderColor"
              >
                <span>&#10003;</span>
                <span>{{ p.label }}</span>
              </span>
            } @else {
              <button
                type="button"
                class="platform-pill locked"
                style="cursor: pointer;"
                title="Upgrade plan to unlock {{ p.label }}"
                (click)="goToStorefront.emit()"
              >
                <span>&#128274;</span>
                <span>{{ p.label }} — Upgrade Plan</span>
              </button>
            }
          }
        </div>
      </div>
    </div>

    <!-- Download Submission Card -->
    <div class="glass-card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Multi-Thread Video Download Orchestrator</h2>
          <p class="card-subtitle">
            Submit a single video URL or an atomic batch of URLs split across parallel HTTP byte-range worker threads.
          </p>
        </div>

        <div class="row-actions">
          <button
            type="button"
            class="btn btn-sm"
            [class.btn-primary]="submitMode === 'single'"
            (click)="submitMode = 'single'"
          >
            Single URL
          </button>
          <button
            type="button"
            class="btn btn-sm"
            [class.btn-primary]="submitMode === 'batch'"
            (click)="submitMode = 'batch'"
          >
            Batch URLs
          </button>
        </div>
      </div>

      @if (bannerMsg) {
        <div
          class="alert-banner"
          [class.alert-error]="bannerType === 'error'"
          [class.alert-success]="bannerType === 'success'"
          style="margin-bottom: 14px;"
        >
          <span>{{ bannerMsg }}</span>
          @if (showUpgradeHint) {
            <button type="button" class="btn btn-sm btn-primary" (click)="goToStorefront.emit()">
              Open Plans &amp; Pricing Storefront
            </button>
          }
        </div>
      }

      <form (ngSubmit)="submitDownload()" style="display: flex; flex-direction: column; gap: 14px;">
        @if (submitMode === 'single') {
          <div class="grid-3">
            <div class="field-group" style="grid-column: span 2;">
              <label class="field-label" for="dl-url">Video URL</label>
              <input
                id="dl-url"
                class="input"
                type="url"
                name="singleUrl"
                [(ngModel)]="singleUrl"
                placeholder="https://www.youtube.com/watch?v=... or https://cdn.example.com/clip.mp4"
                required
              />
            </div>
            <div class="field-group">
              <label class="field-label" for="dl-title">Custom Title (optional)</label>
              <input
                id="dl-title"
                class="input"
                type="text"
                name="singleTitle"
                [(ngModel)]="singleTitle"
                placeholder="My Video Capture"
              />
            </div>
          </div>
        } @else {
          <div class="field-group">
            <label class="field-label" for="dl-batch">Batch Video URLs (one URL per line)</label>
            <textarea
              id="dl-batch"
              class="textarea"
              name="batchUrls"
              [(ngModel)]="batchUrlsText"
              placeholder="https://www.youtube.com/watch?v=...&#10;https://vimeo.com/123456789&#10;https://cdn.example.com/stream.mp4"
            ></textarea>
          </div>
        }

        <div style="display: flex; align-items: end; justify-content: space-between; gap: 12px; flex-wrap: wrap;">
          <div class="field-group" style="min-width: 190px;">
            <label class="field-label" for="dl-threads">
              Threads / File (Max {{ user.max_threads_per_file }})
            </label>
            <select id="dl-threads" class="select" name="threads" [(ngModel)]="selectedThreads">
              @for (t of threadOptions; track t) {
                <option [ngValue]="t">{{ t }} {{ t === 1 ? 'Thread' : 'Threads' }}</option>
              }
            </select>
          </div>

          <div class="row-actions">
            <button type="submit" class="btn btn-primary" [disabled]="submitting || user.role === 'viewer'">
              {{ submitting ? 'Submitting...' : 'Start Multi-Thread Download' }}
            </button>

            @if (demoEnabled) {
              <button
                type="button"
                class="btn btn-emerald"
                [disabled]="seedingDemo || user.role === 'viewer'"
                (click)="runDemoStreams()"
              >
                {{ seedingDemo ? 'Seeding...' : 'Run Allowed Demo Streams' }}
              </button>
            }

            <button type="button" class="btn" (click)="openFolder()">
              Open My Downloads Folder
            </button>
          </div>
        </div>
      </form>
    </div>

    <!-- My Downloads Queue -->
    <div class="glass-card">
      <div class="card-header">
        <div>
          <h2 class="card-title">My Downloads Queue ({{ myJobs.length }})</h2>
          <p class="card-subtitle">
            Live 1.2s telemetry with per-segment worker bars, SHA-256 verification, in-browser playback &amp; space reclamation.
          </p>
        </div>
      </div>

      @if (myJobs.length === 0) {
        <p class="muted" style="margin: 8px 0;">
          No downloads queued yet. Submit a URL above or launch Allowed Demo Streams to watch multi-thread segmentation in action.
        </p>
      } @else {
        <div style="display: flex; flex-direction: column; gap: 14px;">
          @for (job of myJobs; track job.job_id) {
            <div
              style="padding: 15px; border-radius: 14px; background: rgba(2, 6, 23, 0.56); border: 1px solid rgba(148, 163, 184, 0.14);"
            >
              <div style="display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap;">
                <div style="min-width: 240px; flex: 1;">
                  <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                    <span
                      class="badge"
                      [style.color]="getPlatformMeta(job.platform).color"
                      [style.background]="getPlatformMeta(job.platform).bgColor"
                      [style.borderColor]="getPlatformMeta(job.platform).borderColor"
                    >
                      {{ getPlatformMeta(job.platform).label }}
                    </span>

                    <span
                      class="badge"
                      [class.badge-emerald]="job.status === 'completed'"
                      [class.badge-indigo]="job.status === 'running' || job.status === 'merging'"
                      [class.badge-amber]="job.status === 'queued'"
                      [class.badge-rose]="job.status === 'failed' || job.status === 'cancelled'"
                    >
                      {{ job.status.toUpperCase() }}
                    </span>

                    @if (job.file_deleted) {
                      <span class="badge badge-rose">File Deleted (Space Reclaimed)</span>
                    }

                    @if ((job.active_share_count ?? 0) > 0) {
                      <span class="badge badge-cyan">{{ job.active_share_count }} Active Share(s)</span>
                    }

                    <strong style="font-size: 14px;">
                      {{ job.title || job.file_name || job.job_id }}
                    </strong>
                  </div>

                  <div class="muted mono" style="font-size: 11px; margin-top: 5px; word-break: break-all;">
                    {{ job.url }}
                  </div>
                </div>

                <div style="text-align: right; font-size: 12px;">
                  <div>
                    <strong>{{ formatBytes(job.downloaded_bytes) }}</strong>
                    @if (job.total_bytes > 0) {
                      <span class="muted"> / {{ formatBytes(job.total_bytes) }}</span>
                    }
                    · <strong>{{ job.progress_percent.toFixed(1) }}%</strong>
                  </div>
                  <div class="muted">
                    {{ job.threads_allocated }} threads · {{ formatSpeed(job.speed_bps) }}
                    @if (job.sha256) {
                      · <span class="mono" title="{{ job.sha256 }}">SHA256: {{ job.sha256.slice(0, 12) }}…</span>
                    }
                  </div>
                </div>
              </div>

              <div class="progress-track" style="margin-top: 10px;">
                <div
                  class="progress-fill"
                  [class.completed]="job.status === 'completed'"
                  [style.width.%]="job.progress_percent"
                ></div>
              </div>

              @if (job.error_message) {
                <div class="alert-banner alert-error" style="margin-top: 10px; padding: 8px 12px; font-size: 12px;">
                  <span>{{ job.error_message }}</span>
                </div>
              }

              @if (job.segments && job.segments.length > 0) {
                <div class="segments-grid">
                  @for (seg of job.segments; track seg.segment_index) {
                    <div class="segment-box">
                      <div class="segment-meta">
                        <span>Seg #{{ seg.segment_index }}</span>
                        <span>{{ seg.progress_percent.toFixed(0) }}%</span>
                      </div>
                      <div class="progress-track" style="height: 5px;">
                        <div
                          class="progress-fill"
                          [class.completed]="seg.status === 'completed'"
                          [style.width.%]="seg.progress_percent"
                        ></div>
                      </div>
                    </div>
                  }
                </div>
              }

              <div class="row-actions" style="margin-top: 12px;">
                @if (job.status === 'completed' && !job.file_deleted) {
                  <button
                    type="button"
                    class="btn btn-sm btn-primary"
                    (click)="previewJob.emit(job)"
                  >
                    Preview / Play Video
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm"
                    (click)="downloadToDevice(job)"
                  >
                    Save to Device
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm"
                    (click)="openFolder(job.job_id)"
                  >
                    Open Folder
                  </button>
                  @if (user.can_share_downloads) {
                    <button
                      type="button"
                      class="btn btn-sm btn-emerald"
                      (click)="openShareModal(job)"
                    >
                      Share with User
                    </button>
                  }
                  <button
                    type="button"
                    class="btn btn-sm btn-danger"
                    (click)="deleteAndReclaim(job)"
                  >
                    Delete &amp; Reclaim Space
                  </button>
                } @else if (job.status === 'queued' || job.status === 'running' || job.status === 'merging') {
                  <button
                    type="button"
                    class="btn btn-sm btn-danger"
                    (click)="cancelJob(job)"
                  >
                    Cancel
                  </button>
                } @else if (!job.file_deleted) {
                  <button
                    type="button"
                    class="btn btn-sm btn-danger"
                    (click)="deleteAndReclaim(job)"
                  >
                    Remove Record
                  </button>
                }
              </div>
            </div>
          }
        </div>
      }
    </div>

    <!-- Share Modal -->
    @if (shareTargetJob) {
      <div class="modal-backdrop" (click)="closeShareModal()">
        <div class="modal-panel" (click)="$event.stopPropagation()">
          <div class="card-header">
            <div>
              <h3 class="card-title">Share Download with Team / User</h3>
              <p class="card-subtitle">
                {{ shareTargetJob.title || shareTargetJob.file_name || shareTargetJob.job_id }}
              </p>
            </div>
            <button type="button" class="btn btn-sm btn-ghost" (click)="closeShareModal()">Close</button>
          </div>

          <div class="alert-banner alert-info" style="margin-bottom: 14px; font-size: 12px;">
            <span>
              Remaining share quota:
              <strong>{{ quota?.remaining_shared_downloads ?? 0 }}</strong> /
              {{ quota?.max_shared_downloads ?? user.max_shared_downloads }}
              (max {{ user.max_recipients_per_download }} recipients per download)
            </span>
          </div>

          @if (shareError) {
            <div class="alert-banner alert-error" style="margin-bottom: 14px;">
              <span>{{ shareError }}</span>
            </div>
          }

          <form (ngSubmit)="submitShare()" style="display: flex; flex-direction: column; gap: 13px;">
            @if (directoryUsers.length > 0) {
              <div class="field-group">
                <label class="field-label" for="share-dir">Pick User from Directory</label>
                <select
                  id="share-dir"
                  class="select"
                  name="shareDir"
                  [(ngModel)]="shareForm.recipient"
                >
                  <option value="">-- Select a user or type below --</option>
                  @for (u of directoryUsers; track u.user_id) {
                    <option [value]="u.username">
                      {{ u.display_name }} (&#64;{{ u.username }} · {{ u.agent_type_slug }})
                    </option>
                  }
                </select>
              </div>
            }

            <div class="field-group">
              <label class="field-label" for="share-recipient">Recipient Username or Email</label>
              <input
                id="share-recipient"
                class="input"
                type="text"
                name="shareRecipient"
                [(ngModel)]="shareForm.recipient"
                placeholder="e.g. team_lead or alex_pro"
                required
              />
            </div>

            <div class="grid-2">
              <div class="field-group">
                <label class="field-label" for="share-note">Optional Note</label>
                <input
                  id="share-note"
                  class="input"
                  type="text"
                  name="shareNote"
                  [(ngModel)]="shareForm.note"
                  placeholder="Review cut for Q4 campaign"
                />
              </div>
              <div class="field-group">
                <label class="field-label" for="share-exp">Expires In Hours (optional)</label>
                <input
                  id="share-exp"
                  class="input"
                  type="number"
                  min="1"
                  max="8760"
                  name="shareExp"
                  [(ngModel)]="shareForm.expiresInHours"
                  placeholder="Leave blank for no expiry"
                />
              </div>
            </div>

            <div class="row-actions" style="justify-content: flex-end; margin-top: 4px;">
              <button type="button" class="btn" (click)="closeShareModal()">Cancel</button>
              <button type="submit" class="btn btn-emerald" [disabled]="sharingBusy">
                {{ sharingBusy ? 'Sharing...' : 'Grant Share Access' }}
              </button>
            </div>
          </form>
        </div>
      </div>
    }
  `,
})
export class WorkspaceComponent implements OnChanges {
  @Input({ required: true }) user!: EffectivePolicy;
  @Input() quota: QuotaSummary | null = null;
  @Input() jobsResponse: JobsResponse | null = null;
  @Input() demoEnabled = false;

  @Output() refreshRequested = new EventEmitter<void>();
  @Output() goToStorefront = new EventEmitter<void>();
  @Output() previewJob = new EventEmitter<DownloadJob>();
  @Output() quotaUpdated = new EventEmitter<QuotaSummary>();

  submitMode: 'single' | 'batch' = 'single';
  singleUrl = '';
  singleTitle = '';
  batchUrlsText = '';
  selectedThreads = 2;
  threadOptions: number[] = [1, 2];

  submitting = false;
  seedingDemo = false;
  bannerMsg = '';
  bannerType: 'success' | 'error' = 'success';
  showUpgradeHint = false;

  shareTargetJob: DownloadJob | null = null;
  directoryUsers: DirectoryUser[] = [];
  shareForm: { recipient: string; note: string; expiresInHours: number | null } = {
    recipient: '',
    note: '',
    expiresInHours: null,
  };
  shareError = '';
  sharingBusy = false;

  readonly allPlatforms = ALL_PLATFORMS;
  readonly formatBytes = formatBytes;
  readonly formatSpeed = formatSpeed;
  readonly getPlatformMeta = getPlatformMeta;

  constructor(private readonly api: SaasApiService) {}

  get myJobs(): DownloadJob[] {
    return this.jobsResponse?.my_jobs ?? this.jobsResponse?.jobs ?? [];
  }

  ngOnChanges(changes: SimpleChanges): void {
    if (changes['user'] && this.user) {
      const maxT = Math.max(1, Math.min(16, this.user.max_threads_per_file || 1));
      this.threadOptions = Array.from({ length: maxT }, (_, idx) => idx + 1);
      if (this.selectedThreads > maxT || this.selectedThreads < 1) {
        this.selectedThreads = maxT;
      }
    }
  }

  isPlatformAllowed(platformId: string): boolean {
    return this.user.allowed_platforms.includes(platformId);
  }

  async submitDownload(): Promise<void> {
    this.bannerMsg = '';
    this.showUpgradeHint = false;
    this.submitting = true;
    try {
      if (this.submitMode === 'single') {
        const url = this.singleUrl.trim();
        if (!url) {
          throw new Error('Please enter a video URL');
        }
        await this.api.createJobs({
          url,
          title: this.singleTitle.trim() || undefined,
          threads: this.selectedThreads,
        });
        this.singleUrl = '';
        this.singleTitle = '';
        this.bannerType = 'success';
        this.bannerMsg = 'Download job queued in multi-thread orchestrator.';
      } else {
        const lines = this.batchUrlsText
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
        if (lines.length === 0) {
          throw new Error('Please enter at least one URL in batch mode');
        }
        await this.api.createJobs({
          items: lines.map((url) => ({ url, threads: this.selectedThreads })),
        });
        this.batchUrlsText = '';
        this.bannerType = 'success';
        this.bannerMsg = `Queued ${lines.length} multi-thread download job(s).`;
      }
      this.refreshRequested.emit();
    } catch (err) {
      this.bannerType = 'error';
      const msg = this.api.extractErrorMessage(err, 'Unable to queue download');
      this.bannerMsg = msg;
      const lower = msg.toLowerCase();
      this.showUpgradeHint =
        lower.includes('not enabled for your') ||
        lower.includes('quota exceeded') ||
        lower.includes('daily download limit');
    } finally {
      this.submitting = false;
    }
  }

  async runDemoStreams(): Promise<void> {
    this.bannerMsg = '';
    this.showUpgradeHint = false;
    this.seedingDemo = true;
    try {
      const res = await this.api.seedDemo();
      this.bannerType = 'success';
      this.bannerMsg = `Launched ${res.jobs.length} allowed demo stream(s) for your '${this.user.agent_type_name}' tier.`;
      this.refreshRequested.emit();
    } catch (err) {
      this.bannerType = 'error';
      const msg = this.api.extractErrorMessage(err, 'Failed to seed demo streams');
      this.bannerMsg = msg;
      this.showUpgradeHint =
        msg.toLowerCase().includes('quota') || msg.toLowerCase().includes('plan');
    } finally {
      this.seedingDemo = false;
    }
  }

  async openFolder(jobId?: string): Promise<void> {
    try {
      const res = await this.api.openFolder(jobId);
      this.bannerType = 'success';
      this.bannerMsg = `Opened downloads location: ${res.directory}`;
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Unable to open downloads folder');
    }
  }

  async downloadToDevice(job: DownloadJob): Promise<void> {
    try {
      const blob = await this.api.fetchJobFileBlob(job.job_id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = job.file_name || `${job.job_id}.mp4`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to download video file');
    }
  }

  async cancelJob(job: DownloadJob): Promise<void> {
    try {
      await this.api.cancelJob(job.job_id);
      this.refreshRequested.emit();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to cancel job');
    }
  }

  async deleteAndReclaim(job: DownloadJob): Promise<void> {
    try {
      const res = await this.api.deleteJob(job.job_id);
      this.quotaUpdated.emit(res.quota);
      this.bannerType = 'success';
      this.bannerMsg = `Deleted file and reclaimed ${formatBytes(res.reclaimed_bytes)} of storage quota.`;
      this.refreshRequested.emit();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to delete job file');
    }
  }

  async openShareModal(job: DownloadJob): Promise<void> {
    this.shareTargetJob = job;
    this.shareError = '';
    this.shareForm = { recipient: '', note: '', expiresInHours: null };
    try {
      const res = await this.api.getUserDirectory();
      this.directoryUsers = res.users ?? [];
    } catch {
      this.directoryUsers = [];
    }
  }

  closeShareModal(): void {
    this.shareTargetJob = null;
    this.shareError = '';
  }

  async submitShare(): Promise<void> {
    if (!this.shareTargetJob) return;
    this.shareError = '';
    this.sharingBusy = true;
    try {
      const expRaw = this.shareForm.expiresInHours;
      const exp =
        expRaw !== null && expRaw !== undefined && String(expRaw).trim() !== ''
          ? Number(expRaw)
          : null;
      await this.api.shareJob(this.shareTargetJob.job_id, {
        recipient: this.shareForm.recipient.trim(),
        note: this.shareForm.note.trim(),
        expires_in_hours: exp,
      });
      this.bannerType = 'success';
      this.bannerMsg = `Shared '${this.shareTargetJob.title || this.shareTargetJob.file_name || this.shareTargetJob.job_id}' with @${this.shareForm.recipient.trim()}.`;
      this.closeShareModal();
      this.refreshRequested.emit();
    } catch (err) {
      this.shareError = this.api.extractErrorMessage(err, 'Unable to share download');
    } finally {
      this.sharingBusy = false;
    }
  }
}
