import { CommonModule } from '@angular/common';
import { Component, ElementRef, OnDestroy, OnInit, ViewChild } from '@angular/core';
import {
  AgentTypePlan,
  AuthSessionResponse,
  DownloadJob,
  EffectivePolicy,
  HealthStatus,
  JobsResponse,
  QuotaSummary,
} from './core/models/saas.models';
import { SaasApiService } from './core/services/saas-api.service';
import { AdminConsoleComponent } from './features/admin/admin-console.component';
import { AuthLandingComponent } from './features/auth/auth-landing.component';
import { SharingHubComponent } from './features/sharing/sharing-hub.component';
import { StorefrontComponent } from './features/storefront/storefront.component';
import { WorkspaceComponent } from './features/workspace/workspace.component';

type ActiveTab = 'workspace' | 'sharing' | 'storefront' | 'admin';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [
    CommonModule,
    AuthLandingComponent,
    WorkspaceComponent,
    SharingHubComponent,
    StorefrontComponent,
    AdminConsoleComponent,
  ],
  template: `
    <div class="app-shell">
      <header class="topbar">
        <div class="topbar-inner">
          <div class="brand-group">
            <div class="brand-mark">
              <div class="brand-icon">VF</div>
              <div>
                <div class="brand-title">VideoForge Cloud SaaS</div>
                <div class="brand-subtitle">Enterprise Multi-Thread Video Downloader</div>
              </div>
            </div>

            @if (health) {
              <div class="infra-pills">
                <span class="infra-pill">
                  <span class="infra-dot" [class.warn]="!health.database.connected"></span>
                  <span>
                    DB:
                    {{ health.database.engine.startsWith('postgres') ? 'PostgreSQL 16' : 'SQLite WAL' }}
                  </span>
                </span>
                <span class="infra-pill">
                  <span class="infra-dot" [class.warn]="health.cache.engine !== 'valkey'"></span>
                  <span>
                    Cache:
                    {{ health.cache.engine === 'valkey' ? 'Valkey 8' : 'Memory TTL' }}
                  </span>
                </span>
              </div>
            }
          </div>

          @if (user) {
            <nav class="nav-tabs" aria-label="SaaS Navigation">
              <button
                type="button"
                class="nav-tab"
                [class.active]="activeTab === 'workspace'"
                (click)="setTab('workspace')"
              >
                1. Downloader Workspace
              </button>
              <button
                type="button"
                class="nav-tab"
                [class.active]="activeTab === 'sharing'"
                (click)="setTab('sharing')"
              >
                2. Shared Downloads Hub
              </button>
              <button
                type="button"
                class="nav-tab"
                [class.active]="activeTab === 'storefront'"
                (click)="setTab('storefront')"
              >
                3. Plans &amp; Pricing Storefront
              </button>
              @if (user.role === 'admin') {
                <button
                  type="button"
                  class="nav-tab"
                  [class.active]="activeTab === 'admin'"
                  (click)="setTab('admin')"
                >
                  4. Admin Control Center
                </button>
              }
            </nav>

            <div class="user-bar">
              <div class="user-chip">
                <span class="user-name">{{ user.display_name }}</span>
                <span class="badge">{{ user.role }}</span>
                <span class="badge badge-indigo">{{ user.agent_type_name }}</span>
              </div>
              <button type="button" class="btn btn-sm btn-ghost" (click)="signOut()">
                Sign Out
              </button>
            </div>
          }
        </div>
      </header>

      <main class="main-container">
        @if (!bootstrapped) {
          <div class="glass-card" style="text-align: center; padding: 40px;">
            <div class="muted">Connecting to VideoForge Cloud SaaS...</div>
          </div>
        } @else if (!user) {
          <app-auth-landing
            [plans]="plans"
            (authenticated)="onAuthenticated($event)"
          />
        } @else {
          @if (activeTab === 'workspace') {
            <app-workspace
              [user]="user"
              [quota]="quota"
              [jobsResponse]="jobsResponse"
              [demoEnabled]="health?.demo_enabled ?? false"
              (refreshRequested)="refreshWorkspace()"
              (goToStorefront)="setTab('storefront')"
              (previewJob)="openVideoPreview($event)"
              (quotaUpdated)="quota = $event"
            />
          } @else if (activeTab === 'sharing') {
            <app-sharing-hub
              (previewJob)="openVideoPreview($event)"
              (sharesChanged)="refreshWorkspace()"
            />
          } @else if (activeTab === 'storefront') {
            <app-storefront
              [user]="user"
              [plans]="plans"
              (planChanged)="onPlanChanged($event)"
            />
          } @else if (activeTab === 'admin' && user.role === 'admin') {
            <app-admin-console
              (plansChanged)="onAdminMutated()"
            />
          }
        }
      </main>
    </div>

    <!-- In-Browser HTML5 Blob Video Preview Modal -->
    @if (previewTarget) {
      <div class="modal-backdrop" (click)="closeVideoPreview()">
        <div class="modal-panel modal-lg" (click)="$event.stopPropagation()">
          <div class="card-header">
            <div>
              <h3 class="card-title">
                {{ previewTarget.title || previewTarget.file_name || previewTarget.job_id }}
              </h3>
              <p class="card-subtitle">Authenticated in-browser Blob stream playback</p>
            </div>
            <button type="button" class="btn btn-sm btn-ghost" (click)="closeVideoPreview()">
              Close
            </button>
          </div>

          @if (previewLoading) {
            <div class="muted" style="padding: 36px; text-align: center;">
              Loading video stream into secure browser Blob...
            </div>
          } @else if (previewError) {
            <div class="alert-banner alert-error">
              <span>{{ previewError }}</span>
            </div>
          }

          <video
            #previewVideo
            class="video-player"
            [hidden]="previewLoading || !!previewError"
            controls
            autoplay
            playsinline
          ></video>
        </div>
      </div>
    }
  `,
})
export class AppComponent implements OnInit, OnDestroy {
  @ViewChild('previewVideo') previewVideoRef?: ElementRef<HTMLVideoElement>;

  bootstrapped = false;
  health: HealthStatus | null = null;
  plans: AgentTypePlan[] = [];

  user: EffectivePolicy | null = null;
  quota: QuotaSummary | null = null;
  jobsResponse: JobsResponse | null = null;
  activeTab: ActiveTab = 'workspace';

  previewTarget: DownloadJob | null = null;
  previewLoading = false;
  previewError = '';
  private previewBlobUrl: string | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly api: SaasApiService) {}

  async ngOnInit(): Promise<void> {
    this.syncInitialTabFromPath();
    await Promise.all([this.loadHealth(), this.loadCatalogPlans()]);

    if (this.api.getToken()) {
      try {
        const me = await this.api.getMe();
        this.user = me.user;
        this.quota = me.quota;
        if (this.activeTab === 'admin' && this.user.role !== 'admin') {
          this.activeTab = 'workspace';
        }
        await this.refreshWorkspace();
        this.startPolling();
      } catch {
        this.api.setToken(null);
        this.user = null;
      }
    }
    this.bootstrapped = true;
  }

  ngOnDestroy(): void {
    this.stopPolling();
    this.revokePreviewUrl();
  }

  private syncInitialTabFromPath(): void {
    const path = window.location.pathname.toLowerCase();
    if (path === '/sharing') this.activeTab = 'sharing';
    else if (path === '/storefront') this.activeTab = 'storefront';
    else if (path === '/admin') this.activeTab = 'admin';
    else this.activeTab = 'workspace';
  }

  setTab(tab: ActiveTab): void {
    if (tab === 'admin' && this.user?.role !== 'admin') {
      return;
    }
    this.activeTab = tab;
    try {
      window.history.replaceState(null, '', `/${tab}`);
    } catch {
      // Ignore history restrictions
    }
  }

  private async loadHealth(): Promise<void> {
    try {
      this.health = await this.api.getHealth();
    } catch {
      this.health = null;
    }
  }

  private async loadCatalogPlans(): Promise<void> {
    try {
      const res = await this.api.getCatalogPlans();
      this.plans = res.plans ?? [];
    } catch {
      this.plans = [];
    }
  }

  async onAuthenticated(session: AuthSessionResponse): Promise<void> {
    this.user = session.user;
    this.quota = session.quota;
    this.setTab('workspace');
    await Promise.all([this.loadCatalogPlans(), this.refreshWorkspace()]);
    this.startPolling();
  }

  async onPlanChanged(event: { user: EffectivePolicy; quota: QuotaSummary }): Promise<void> {
    this.user = event.user;
    this.quota = event.quota;
    await this.refreshWorkspace();
  }

  async onAdminMutated(): Promise<void> {
    await this.loadCatalogPlans();
    try {
      const me = await this.api.getMe();
      this.user = me.user;
      this.quota = me.quota;
    } catch {
      // Ignore
    }
  }

  async refreshWorkspace(): Promise<void> {
    if (!this.user) return;
    try {
      const data = await this.api.getJobs();
      this.jobsResponse = data;
      if (data.user) this.user = data.user;
      if (data.quota) this.quota = data.quota;
    } catch {
      // If token expired, clear session cleanly
      if (!this.api.getToken()) {
        this.user = null;
        this.stopPolling();
      }
    }
  }

  private startPolling(): void {
    this.stopPolling();
    this.pollTimer = setInterval(() => {
      if (this.user) {
        void this.refreshWorkspace();
      }
    }, 1200);
  }

  private stopPolling(): void {
    if (this.pollTimer !== null) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  async signOut(): Promise<void> {
    this.stopPolling();
    this.closeVideoPreview();
    await this.api.logout();
    this.user = null;
    this.quota = null;
    this.jobsResponse = null;
    try {
      window.history.replaceState(null, '', '/');
    } catch {
      // Ignore
    }
  }

  async openVideoPreview(job: DownloadJob): Promise<void> {
    this.closeVideoPreview();
    this.previewTarget = job;
    this.previewLoading = true;
    this.previewError = '';

    try {
      const blob = await this.api.fetchJobFileBlob(job.job_id);
      if (this.previewTarget?.job_id !== job.job_id) {
        return;
      }
      this.previewBlobUrl = URL.createObjectURL(blob);
      this.previewLoading = false;
      setTimeout(() => {
        const videoEl = this.previewVideoRef?.nativeElement;
        if (videoEl && this.previewBlobUrl) {
          videoEl.src = this.previewBlobUrl;
          void videoEl.play().catch(() => undefined);
        }
      }, 0);
    } catch (err) {
      this.previewLoading = false;
      this.previewError = this.api.extractErrorMessage(err, 'Failed to stream video');
    }
  }

  closeVideoPreview(): void {
    const videoEl = this.previewVideoRef?.nativeElement;
    if (videoEl) {
      videoEl.pause();
      videoEl.removeAttribute('src');
      videoEl.load();
    }
    this.revokePreviewUrl();
    this.previewTarget = null;
    this.previewLoading = false;
    this.previewError = '';
  }

  private revokePreviewUrl(): void {
    if (this.previewBlobUrl) {
      URL.revokeObjectURL(this.previewBlobUrl);
      this.previewBlobUrl = null;
    }
  }
}
