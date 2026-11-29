import { CommonModule } from '@angular/common';
import { Component, EventEmitter, OnInit, Output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import {
  ALL_PLATFORMS,
  AdminOverview,
  AdminUser,
  AgentTypePlan,
  AuditLogItem,
} from '../../core/models/saas.models';
import { SaasApiService } from '../../core/services/saas-api.service';
import { formatBytes, formatEpoch, formatUsd } from '../../core/utils/format';

interface PlanFormModel {
  slug: string;
  name: string;
  badge_text: string;
  tagline: string;
  description: string;
  price_monthly_usd: number;
  price_annual_usd: number;
  max_storage_mb: number;
  can_share_downloads: boolean;
  max_shared_downloads: number;
  max_recipients_per_download: number;
  max_concurrent_jobs: number;
  max_threads_per_file: number;
  max_daily_downloads: number;
  retention_days: number;
  is_active_for_sale: boolean;
  is_featured: boolean;
  allowed_platforms: Set<string>;
}

@Component({
  selector: 'app-admin-console',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <!-- KPI & Infra Overview -->
    <div class="glass-card">
      <div class="card-header" style="margin-bottom: 12px;">
        <div>
          <h2 class="card-title">Admin Control Center &amp; Commercial Telemetry</h2>
          <p class="card-subtitle">
            Manage ready-to-sale Agent Types, RBAC users, per-agent quota overrides, global switches, and audit logs.
          </p>
        </div>
        <button type="button" class="btn btn-sm" (click)="loadAll()" [disabled]="loading">
          {{ loading ? 'Refreshing...' : 'Refresh Console' }}
        </button>
      </div>

      @if (bannerMsg) {
        <div
          class="alert-banner"
          [class.alert-error]="bannerType === 'error'"
          [class.alert-success]="bannerType === 'success'"
          style="margin-bottom: 14px;"
        >
          <span>{{ bannerMsg }}</span>
        </div>
      }

      @if (overview) {
        <div class="grid-4" style="margin-bottom: 12px;">
          <div class="kpi-card">
            <span class="kpi-label">Monthly Recurring Revenue (MRR)</span>
            <div class="kpi-value" style="color: var(--emerald-400);">
              {{ formatUsd(overview.mrr_usd) }}
            </div>
            <div class="kpi-sub">ARR: {{ formatUsd(overview.arr_usd) }} / year</div>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Active Tenant Accounts</span>
            <div class="kpi-value">
              {{ overview.active_users }}
              <span class="muted" style="font-size: 14px; font-weight: 500;">/ {{ overview.total_users }}</span>
            </div>
            <div class="kpi-sub">
              Jobs: {{ overview.completed_jobs }} completed · {{ overview.active_jobs }} active
            </div>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Storage Used vs Allocated</span>
            <div class="kpi-value" style="font-size: 20px;">
              {{ formatBytes(overview.total_storage_used_bytes) }}
            </div>
            <div class="kpi-sub">
              Allocated: {{ formatBytes(overview.total_storage_allocated_bytes) }} ·
              Active Shares: {{ overview.total_active_shares }}
            </div>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Infrastructure Engines</span>
            <div style="display: flex; flex-direction: column; gap: 4px; margin-top: 2px;">
              <div style="font-size: 13px; display: flex; align-items: center; flex-wrap: wrap; gap: 6px;">
                <span>DB: <strong>{{ overview.database.engine.toUpperCase() }}</strong></span>
                <span
                  class="badge"
                  [class.badge-emerald]="overview.database.connected"
                  [class.badge-rose]="!overview.database.connected"
                >
                  {{ overview.database.connected ? 'Connected' : 'Offline' }}
                </span>
                @if (overview.database.tls_enabled) {
                  <span class="badge badge-emerald" [title]="overview.database.sslmode || 'TLS enabled'">TLS</span>
                } @else if (overview.database.is_remote) {
                  <span class="badge badge-amber" [title]="overview.database.sslmode || 'Remote connection without TLS'">No-TLS</span>
                } @else {
                  <span class="badge badge-cyan" title="Local database connection">Local</span>
                }
              </div>
              <div style="font-size: 13px; display: flex; align-items: center; flex-wrap: wrap; gap: 6px;">
                <span>Cache: <strong>{{ overview.cache.engine.toUpperCase() }}</strong></span>
                @if (overview.cache.auth_configured) {
                  <span class="badge badge-emerald" title="Valkey password authentication configured">Auth</span>
                }
                @if (overview.cache.tls_enabled) {
                  <span class="badge badge-emerald" title="Valkey TLS enabled">TLS</span>
                }
                @if (!overview.cache.connected && overview.cache.allow_fallback !== false) {
                  <span class="badge badge-amber" title="Using in-memory fallback cache">Fallback</span>
                }
                <span class="muted" style="font-size: 11px;">
                  {{ overview.cache.hits }} hits / {{ overview.cache.misses }} misses ·
                  {{ overview.cache.latency_ms.toFixed(1) }} ms
                </span>
              </div>
              @if ((overview.database.security_warnings?.length || 0) + (overview.cache.security_warnings?.length || 0) > 0) {
                <div style="margin-top: 2px; display: flex; align-items: center; gap: 6px;">
                  <span
                    class="badge badge-amber"
                    [title]="infraSecurityWarnings(overview).join(' | ')"
                  >
                    &#9888; {{ infraSecurityWarnings(overview).length }} Security {{ infraSecurityWarnings(overview).length === 1 ? 'Warning' : 'Warnings' }}
                  </span>
                </div>
              }
            </div>
          </div>
        </div>
      }

      <div class="nav-tabs" style="margin-top: 6px;">
        <button
          type="button"
          class="nav-tab"
          [class.active]="subTab === 'plans'"
          (click)="subTab = 'plans'"
        >
          A. Agent Types &amp; Plan Builder
        </button>
        <button
          type="button"
          class="nav-tab"
          [class.active]="subTab === 'users'"
          (click)="subTab = 'users'"
        >
          B. Users, Roles &amp; Overrides
        </button>
        <button
          type="button"
          class="nav-tab"
          [class.active]="subTab === 'audit'"
          (click)="subTab = 'audit'"
        >
          C. Audit Logs &amp; Settings
        </button>
      </div>
    </div>

    <!-- Sub-Tab A: Agent Types & Commercial Plan Builder -->
    @if (subTab === 'plans') {
      <div class="glass-card">
        <div class="card-header">
          <div>
            <h3 class="card-title">
              {{ editingExistingPlan ? 'Edit Agent Type: ' + planForm.slug : 'Create New Commercial Agent Type' }}
            </h3>
            <p class="card-subtitle">
              Configure pricing, storage quota, sharing limits, thread velocity, and 16-platform entitlements.
            </p>
          </div>
          <button type="button" class="btn btn-sm" (click)="resetPlanForm()">
            + New Agent Type
          </button>
        </div>

        <form (ngSubmit)="saveAgentType()" style="display: flex; flex-direction: column; gap: 14px;">
          <div class="grid-4">
            <div class="field-group">
              <label class="field-label" for="plan-slug">Slug ID</label>
              <input
                id="plan-slug"
                class="input"
                type="text"
                name="planSlug"
                [(ngModel)]="planForm.slug"
                [readonly]="editingExistingPlan"
                placeholder="e.g. vip_studio"
                required
              />
            </div>
            <div class="field-group">
              <label class="field-label" for="plan-name">Plan Name</label>
              <input
                id="plan-name"
                class="input"
                type="text"
                name="planName"
                [(ngModel)]="planForm.name"
                placeholder="VIP Studio"
                required
              />
            </div>
            <div class="field-group">
              <label class="field-label" for="plan-badge">Badge Text</label>
              <input
                id="plan-badge"
                class="input"
                type="text"
                name="planBadge"
                [(ngModel)]="planForm.badge_text"
                placeholder="Best Value"
              />
            </div>
            <div class="field-group">
              <label class="field-label" for="plan-tagline">Tagline</label>
              <input
                id="plan-tagline"
                class="input"
                type="text"
                name="planTagline"
                [(ngModel)]="planForm.tagline"
                placeholder="High-throughput media tier"
              />
            </div>
          </div>

          <div class="field-group">
            <label class="field-label" for="plan-desc">Commercial Description</label>
            <input
              id="plan-desc"
              class="input"
              type="text"
              name="planDesc"
              [(ngModel)]="planForm.description"
              placeholder="Summary shown on the Ready-to-Sale Storefront"
            />
          </div>

          <div class="grid-4">
            <div class="field-group">
              <label class="field-label" for="plan-pm">Monthly Price (USD)</label>
              <input id="plan-pm" class="input" type="number" step="0.01" min="0" name="pm" [(ngModel)]="planForm.price_monthly_usd" />
            </div>
            <div class="field-group">
              <label class="field-label" for="plan-pa">Annual Price (USD)</label>
              <input id="plan-pa" class="input" type="number" step="0.01" min="0" name="pa" [(ngModel)]="planForm.price_annual_usd" />
            </div>
            <div class="field-group">
              <label class="field-label" for="plan-storage">Max Storage (MB)</label>
              <input id="plan-storage" class="input" type="number" min="1" name="storageMb" [(ngModel)]="planForm.max_storage_mb" />
            </div>
            <div class="field-group">
              <label class="field-label" for="plan-ret">Retention (Days)</label>
              <input id="plan-ret" class="input" type="number" min="1" max="3650" name="retDays" [(ngModel)]="planForm.retention_days" />
            </div>
          </div>

          <div class="grid-4">
            <div class="field-group">
              <label class="field-label" for="plan-shares">Max Shared Downloads</label>
              <input id="plan-shares" class="input" type="number" min="0" name="maxShares" [(ngModel)]="planForm.max_shared_downloads" />
            </div>
            <div class="field-group">
              <label class="field-label" for="plan-rec">Max Recipients / Share</label>
              <input id="plan-rec" class="input" type="number" min="0" name="maxRec" [(ngModel)]="planForm.max_recipients_per_download" />
            </div>
            <div class="field-group">
              <label class="field-label" for="plan-threads">Max Threads / File (1-16)</label>
              <input id="plan-threads" class="input" type="number" min="1" max="16" name="maxThreads" [(ngModel)]="planForm.max_threads_per_file" />
            </div>
            <div class="field-group">
              <label class="field-label" for="plan-jobs">Max Concurrent Jobs</label>
              <input id="plan-jobs" class="input" type="number" min="1" max="64" name="maxJobs" [(ngModel)]="planForm.max_concurrent_jobs" />
            </div>
          </div>

          <div class="grid-4" style="align-items: center;">
            <div class="field-group">
              <label class="field-label" for="plan-daily">Max Daily Downloads</label>
              <input id="plan-daily" class="input" type="number" min="0" name="maxDaily" [(ngModel)]="planForm.max_daily_downloads" />
            </div>
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-top: 18px;">
              <input type="checkbox" name="canShare" [(ngModel)]="planForm.can_share_downloads" />
              <span>Can Share Downloads</span>
            </label>
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-top: 18px;">
              <input type="checkbox" name="forSale" [(ngModel)]="planForm.is_active_for_sale" />
              <span>Active For Sale</span>
            </label>
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-top: 18px;">
              <input type="checkbox" name="featured" [(ngModel)]="planForm.is_featured" />
              <span>Featured Plan</span>
            </label>
          </div>

          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <span class="field-label">16-Platform Entitlement Grid ({{ planForm.allowed_platforms.size }} selected)</span>
              <div class="row-actions">
                <button type="button" class="btn btn-sm" (click)="selectAllPlanPlatforms(true)">Select All 16</button>
                <button type="button" class="btn btn-sm" (click)="selectAllPlanPlatforms(false)">Core Only</button>
              </div>
            </div>
            <div class="grid-4" style="gap: 8px;">
              @for (p of allPlatforms; track p.id) {
                <label
                  style="display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-radius: 10px; background: rgba(2, 6, 23, 0.52); border: 1px solid rgba(148, 163, 184, 0.14); cursor: pointer;"
                >
                  <input
                    type="checkbox"
                    [checked]="planForm.allowed_platforms.has(p.id)"
                    (change)="togglePlanPlatform(p.id)"
                  />
                  <span [style.color]="p.color" style="font-weight: 600; font-size: 12px;">{{ p.label }}</span>
                </label>
              }
            </div>
          </div>

          <div class="row-actions" style="justify-content: flex-end;">
            <button type="submit" class="btn btn-emerald" [disabled]="savingPlan">
              {{ savingPlan ? 'Saving Agent Type...' : 'Save Agent Type Plan' }}
            </button>
          </div>
        </form>
      </div>

      <div class="glass-card">
        <div class="card-header">
          <h3 class="card-title">Existing Commercial Agent Types ({{ agentTypes.length }})</h3>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Plan</th>
                <th>Pricing</th>
                <th>Storage</th>
                <th>Shares</th>
                <th>Platforms</th>
                <th>Subscribers</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              @for (plan of agentTypes; track plan.slug) {
                <tr>
                  <td>
                    <div><strong>{{ plan.name }}</strong></div>
                    <div class="muted mono" style="font-size: 11px;">{{ plan.slug }}</div>
                  </td>
                  <td>{{ formatUsd(plan.price_monthly_usd) }}/mo · {{ formatUsd(plan.price_annual_usd) }}/yr</td>
                  <td>{{ formatBytes(plan.max_storage_bytes) }}</td>
                  <td>{{ plan.max_shared_downloads }} ({{ plan.max_recipients_per_download }}/file)</td>
                  <td>{{ plan.allowed_platforms.length }} / 16</td>
                  <td>{{ plan.subscriber_count ?? 0 }}</td>
                  <td>
                    @if (plan.is_active_for_sale) {
                      <span class="badge badge-emerald">For Sale</span>
                    } @else {
                      <span class="badge badge-amber">Hidden</span>
                    }
                  </td>
                  <td>
                    <button type="button" class="btn btn-sm btn-primary" (click)="editPlan(plan)">
                      Edit Plan
                    </button>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>
    }

    <!-- Sub-Tab B: Users, Roles & Custom Per-Agent Overrides -->
    @if (subTab === 'users') {
      <div class="glass-card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Create New Tenant User</h3>
            <p class="card-subtitle">Provision an account with explicit RBAC role and Agent Type plan.</p>
          </div>
        </div>

        <form (ngSubmit)="createUser()" style="display: flex; flex-direction: column; gap: 12px;">
          <div class="grid-3">
            <div class="field-group">
              <label class="field-label" for="nu-user">Username</label>
              <input id="nu-user" class="input" type="text" name="nuUser" [(ngModel)]="newUserForm.username" required />
            </div>
            <div class="field-group">
              <label class="field-label" for="nu-email">Email</label>
              <input id="nu-email" class="input" type="email" name="nuEmail" [(ngModel)]="newUserForm.email" required />
            </div>
            <div class="field-group">
              <label class="field-label" for="nu-name">Display Name</label>
              <input id="nu-name" class="input" type="text" name="nuName" [(ngModel)]="newUserForm.display_name" />
            </div>
          </div>

          <div class="grid-4" style="align-items: end;">
            <div class="field-group">
              <label class="field-label" for="nu-pw">Initial Password</label>
              <input id="nu-pw" class="input" type="password" name="nuPw" [(ngModel)]="newUserForm.password" required />
            </div>
            <div class="field-group">
              <label class="field-label" for="nu-role">Role</label>
              <select id="nu-role" class="select" name="nuRole" [(ngModel)]="newUserForm.role">
                <option value="agent">agent</option>
                <option value="manager">manager</option>
                <option value="viewer">viewer</option>
                <option value="admin">admin</option>
              </select>
            </div>
            <div class="field-group">
              <label class="field-label" for="nu-plan">Agent Type</label>
              <select id="nu-plan" class="select" name="nuPlan" [(ngModel)]="newUserForm.agent_type_slug">
                @for (plan of agentTypes; track plan.slug) {
                  <option [value]="plan.slug">{{ plan.name }}</option>
                }
              </select>
            </div>
            <button type="submit" class="btn btn-emerald" [disabled]="creatingUser">
              {{ creatingUser ? 'Creating...' : 'Create User' }}
            </button>
          </div>
        </form>
      </div>

      <div class="glass-card">
        <div class="card-header">
          <h3 class="card-title">Tenant Users &amp; Live Quotas ({{ users.length }})</h3>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>User</th>
                <th>Role</th>
                <th>Agent Type</th>
                <th>Storage (Used / Max)</th>
                <th>Shares</th>
                <th>Status</th>
                <th>Overrides</th>
              </tr>
            </thead>
            <tbody>
              @for (u of users; track u.user_id) {
                <tr>
                  <td>
                    <div><strong>{{ u.display_name }}</strong></div>
                    <div class="muted mono" style="font-size: 11px;">&#64;{{ u.username }} · {{ u.email }}</div>
                  </td>
                  <td>
                    <select
                      class="select"
                      style="padding: 5px 8px; min-width: 105px;"
                      [ngModel]="u.role"
                      (ngModelChange)="updateUserInline(u, { role: $event })"
                    >
                      <option value="admin">admin</option>
                      <option value="manager">manager</option>
                      <option value="agent">agent</option>
                      <option value="viewer">viewer</option>
                    </select>
                  </td>
                  <td>
                    <select
                      class="select"
                      style="padding: 5px 8px; min-width: 140px;"
                      [ngModel]="u.agent_type_slug"
                      (ngModelChange)="updateUserInline(u, { agent_type_slug: $event })"
                    >
                      @for (plan of agentTypes; track plan.slug) {
                        <option [value]="plan.slug">{{ plan.name }}</option>
                      }
                    </select>
                  </td>
                  <td style="min-width: 170px;">
                    <div style="font-size: 12px;">
                      {{ formatBytes(u.quota.total_accounted_bytes) }} / {{ formatBytes(u.quota.max_storage_bytes) }}
                    </div>
                    <div class="progress-track" style="height: 6px; margin-top: 4px;">
                      <div class="progress-fill" [style.width.%]="u.quota.storage_percent"></div>
                    </div>
                  </td>
                  <td>{{ u.quota.active_shared_downloads }} / {{ u.quota.max_shared_downloads }}</td>
                  <td>
                    <button
                      type="button"
                      class="btn btn-sm"
                      [class.btn-emerald]="u.is_active"
                      [class.btn-danger]="!u.is_active"
                      (click)="updateUserInline(u, { is_active: !u.is_active })"
                    >
                      {{ u.is_active ? 'Active' : 'Suspended' }}
                    </button>
                  </td>
                  <td>
                    <button type="button" class="btn btn-sm btn-primary" (click)="openOverridesModal(u)">
                      {{ u.has_custom_overrides ? 'Edit Overrides *' : 'Custom Overrides' }}
                    </button>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>
    }

    <!-- Sub-Tab C: Security & Commercial Audit Logs + Global Settings -->
    @if (subTab === 'audit') {
      <div class="glass-card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Global Platform Settings</h3>
            <p class="card-subtitle">Control self-registration, self-service plan upgrades, and branding.</p>
          </div>
        </div>

        <form (ngSubmit)="saveGlobalSettings()" style="display: flex; flex-direction: column; gap: 12px;">
          <div class="grid-3" style="align-items: center;">
            <div class="field-group">
              <label class="field-label" for="gs-site">Site Name</label>
              <input id="gs-site" class="input" type="text" name="siteName" [(ngModel)]="settingsForm.site_name" />
            </div>
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-top: 18px;">
              <input type="checkbox" name="allowReg" [(ngModel)]="settingsForm.allow_self_registration" />
              <span>Allow Self-Registration</span>
            </label>
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-top: 18px;">
              <input type="checkbox" name="allowUpgrade" [(ngModel)]="settingsForm.allow_demo_self_upgrade" />
              <span>Allow Self-Service Plan Upgrades</span>
            </label>
          </div>
          <div class="row-actions" style="justify-content: flex-end;">
            <button type="submit" class="btn btn-primary" [disabled]="savingSettings">
              {{ savingSettings ? 'Saving...' : 'Save Global Settings' }}
            </button>
          </div>
        </form>
      </div>

      <div class="glass-card">
        <div class="card-header">
          <h3 class="card-title">Security &amp; Commercial Audit Log ({{ auditLogs.length }})</h3>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              @for (log of auditLogs; track log.log_id) {
                <tr>
                  <td class="muted">{{ formatEpoch(log.created_at) }}</td>
                  <td class="mono">{{ log.actor_username || 'system' }}</td>
                  <td><span class="badge badge-indigo">{{ log.action }}</span></td>
                  <td class="mono" style="font-size: 12px;">{{ log.target_type }}:{{ log.target_id }}</td>
                  <td class="mono muted" style="font-size: 11px;">{{ formatDetails(log.details) }}</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>
    }

    <!-- Custom Overrides Modal -->
    @if (overrideUser) {
      <div class="modal-backdrop" (click)="overrideUser = null">
        <div class="modal-panel modal-lg" (click)="$event.stopPropagation()">
          <div class="card-header">
            <div>
              <h3 class="card-title">Custom Per-Agent Overrides — &#64;{{ overrideUser.username }}</h3>
              <p class="card-subtitle">
                Leave numeric fields blank to inherit defaults from '{{ overrideUser.agent_type_name }}'.
              </p>
            </div>
            <button type="button" class="btn btn-sm btn-ghost" (click)="overrideUser = null">Close</button>
          </div>

          <form (ngSubmit)="saveOverrides()" style="display: flex; flex-direction: column; gap: 14px;">
            <div class="grid-3">
              <div class="field-group">
                <label class="field-label" for="ov-storage">Custom Storage (MB)</label>
                <input
                  id="ov-storage"
                  class="input"
                  type="number"
                  min="1"
                  name="ovStorageMb"
                  [(ngModel)]="overrideForm.storageMb"
                  placeholder="Inherit plan default"
                />
              </div>
              <div class="field-group">
                <label class="field-label" for="ov-shares">Custom Max Shares</label>
                <input
                  id="ov-shares"
                  class="input"
                  type="number"
                  min="0"
                  name="ovShares"
                  [(ngModel)]="overrideForm.maxShares"
                  placeholder="Inherit plan default"
                />
              </div>
              <div class="field-group">
                <label class="field-label" for="ov-threads">Custom Threads / File (1-16)</label>
                <input
                  id="ov-threads"
                  class="input"
                  type="number"
                  min="1"
                  max="16"
                  name="ovThreads"
                  [(ngModel)]="overrideForm.maxThreads"
                  placeholder="Inherit plan default"
                />
              </div>
            </div>

            <div>
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                <label style="display: flex; align-items: center; gap: 8px; cursor: pointer;">
                  <input type="checkbox" name="useCustomPlats" [(ngModel)]="overrideForm.overridePlatforms" />
                  <span class="field-label" style="margin: 0;">Override Allowed Platforms for this Agent</span>
                </label>
              </div>
              @if (overrideForm.overridePlatforms) {
                <div class="grid-4" style="gap: 8px;">
                  @for (p of allPlatforms; track p.id) {
                    <label
                      style="display: flex; align-items: center; gap: 8px; padding: 7px 10px; border-radius: 8px; background: rgba(2, 6, 23, 0.5); border: 1px solid rgba(148, 163, 184, 0.14); cursor: pointer;"
                    >
                      <input
                        type="checkbox"
                        [checked]="overrideForm.platforms.has(p.id)"
                        (change)="toggleOverridePlatform(p.id)"
                      />
                      <span [style.color]="p.color" style="font-size: 12px; font-weight: 600;">{{ p.label }}</span>
                    </label>
                  }
                </div>
              }
            </div>

            <div class="row-actions" style="justify-content: flex-end;">
              <button type="button" class="btn" (click)="clearAllOverrides()">Reset All to Plan Defaults</button>
              <button type="submit" class="btn btn-primary">Save Custom Overrides</button>
            </div>
          </form>
        </div>
      </div>
    }
  `,
})
export class AdminConsoleComponent implements OnInit {
  @Output() plansChanged = new EventEmitter<void>();

  subTab: 'plans' | 'users' | 'audit' = 'plans';
  loading = false;
  bannerMsg = '';
  bannerType: 'success' | 'error' = 'success';

  overview: AdminOverview | null = null;
  agentTypes: AgentTypePlan[] = [];
  users: AdminUser[] = [];
  auditLogs: AuditLogItem[] = [];

  editingExistingPlan = false;
  savingPlan = false;
  planForm: PlanFormModel = this.blankPlanForm();

  creatingUser = false;
  newUserForm = {
    username: '',
    email: '',
    display_name: '',
    password: '',
    role: 'agent',
    agent_type_slug: 'starter',
    is_active: true,
  };

  savingSettings = false;
  settingsForm = {
    site_name: 'VideoForge Cloud',
    allow_self_registration: true,
    allow_demo_self_upgrade: true,
  };

  overrideUser: AdminUser | null = null;
  overrideForm: {
    storageMb: number | null;
    maxShares: number | null;
    maxThreads: number | null;
    overridePlatforms: boolean;
    platforms: Set<string>;
  } = {
    storageMb: null,
    maxShares: null,
    maxThreads: null,
    overridePlatforms: false,
    platforms: new Set<string>(),
  };

  readonly allPlatforms = ALL_PLATFORMS;
  readonly formatBytes = formatBytes;
  readonly formatEpoch = formatEpoch;
  readonly formatUsd = formatUsd;

  constructor(private readonly api: SaasApiService) {}

  async ngOnInit(): Promise<void> {
    await this.loadAll();
  }

  private blankPlanForm(): PlanFormModel {
    return {
      slug: '',
      name: '',
      badge_text: '',
      tagline: '',
      description: '',
      price_monthly_usd: 29,
      price_annual_usd: 276,
      max_storage_mb: 1024,
      can_share_downloads: true,
      max_shared_downloads: 25,
      max_recipients_per_download: 5,
      max_concurrent_jobs: 4,
      max_threads_per_file: 4,
      max_daily_downloads: 100,
      retention_days: 30,
      is_active_for_sale: true,
      is_featured: false,
      allowed_platforms: new Set(['youtube', 'vimeo', 'reddit', 'direct_media']),
    };
  }

  async loadAll(): Promise<void> {
    this.loading = true;
    try {
      const [ov, plansRes, usersRes, logsRes] = await Promise.all([
        this.api.getAdminOverview(),
        this.api.getAdminAgentTypes(),
        this.api.getAdminUsers(),
        this.api.getAdminAuditLogs(100),
      ]);
      this.overview = ov;
      this.agentTypes = plansRes.agent_types ?? [];
      this.users = usersRes.users ?? [];
      this.auditLogs = logsRes.logs ?? [];
      if (ov.settings) {
        this.settingsForm = {
          site_name: ov.settings['site_name'] || 'VideoForge Cloud',
          allow_self_registration: ov.settings['allow_self_registration'] !== 'false',
          allow_demo_self_upgrade: ov.settings['allow_demo_self_upgrade'] !== 'false',
        };
      }
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to load admin console');
    } finally {
      this.loading = false;
    }
  }

  resetPlanForm(): void {
    this.editingExistingPlan = false;
    this.planForm = this.blankPlanForm();
  }

  editPlan(plan: AgentTypePlan): void {
    this.editingExistingPlan = true;
    this.planForm = {
      slug: plan.slug,
      name: plan.name,
      badge_text: plan.badge_text,
      tagline: plan.tagline,
      description: plan.description,
      price_monthly_usd: plan.price_monthly_usd,
      price_annual_usd: plan.price_annual_usd,
      max_storage_mb: Math.max(1, Math.round(plan.max_storage_bytes / (1024 * 1024))),
      can_share_downloads: plan.can_share_downloads,
      max_shared_downloads: plan.max_shared_downloads,
      max_recipients_per_download: plan.max_recipients_per_download,
      max_concurrent_jobs: plan.max_concurrent_jobs,
      max_threads_per_file: plan.max_threads_per_file,
      max_daily_downloads: plan.max_daily_downloads,
      retention_days: plan.retention_days,
      is_active_for_sale: plan.is_active_for_sale,
      is_featured: plan.is_featured,
      allowed_platforms: new Set(plan.allowed_platforms),
    };
  }

  togglePlanPlatform(id: string): void {
    if (this.planForm.allowed_platforms.has(id)) {
      if (this.planForm.allowed_platforms.size > 1) {
        this.planForm.allowed_platforms.delete(id);
      }
    } else {
      this.planForm.allowed_platforms.add(id);
    }
  }

  selectAllPlanPlatforms(all: boolean): void {
    this.planForm.allowed_platforms = all
      ? new Set(ALL_PLATFORMS.map((p) => p.id))
      : new Set(['youtube', 'vimeo', 'reddit', 'direct_media']);
  }

  async saveAgentType(): Promise<void> {
    this.bannerMsg = '';
    this.savingPlan = true;
    try {
      await this.api.upsertAdminAgentType({
        slug: this.planForm.slug.trim().toLowerCase(),
        name: this.planForm.name.trim(),
        badge_text: this.planForm.badge_text.trim(),
        tagline: this.planForm.tagline.trim(),
        description: this.planForm.description.trim(),
        price_monthly_usd: Number(this.planForm.price_monthly_usd),
        price_annual_usd: Number(this.planForm.price_annual_usd),
        max_storage_bytes: Math.max(1, Math.round(Number(this.planForm.max_storage_mb) * 1024 * 1024)),
        can_share_downloads: Boolean(this.planForm.can_share_downloads),
        max_shared_downloads: Math.round(Number(this.planForm.max_shared_downloads)),
        max_recipients_per_download: Math.round(Number(this.planForm.max_recipients_per_download)),
        max_concurrent_jobs: Math.round(Number(this.planForm.max_concurrent_jobs)),
        max_threads_per_file: Math.round(Number(this.planForm.max_threads_per_file)),
        max_daily_downloads: Math.round(Number(this.planForm.max_daily_downloads)),
        retention_days: Math.round(Number(this.planForm.retention_days)),
        is_active_for_sale: Boolean(this.planForm.is_active_for_sale),
        is_featured: Boolean(this.planForm.is_featured),
        allowed_platforms: Array.from(this.planForm.allowed_platforms),
      });
      this.bannerType = 'success';
      this.bannerMsg = `Saved commercial Agent Type '${this.planForm.name}'.`;
      await this.loadAll();
      this.plansChanged.emit();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to save agent type');
    } finally {
      this.savingPlan = false;
    }
  }

  async createUser(): Promise<void> {
    this.bannerMsg = '';
    this.creatingUser = true;
    try {
      await this.api.createAdminUser(this.newUserForm);
      this.bannerType = 'success';
      this.bannerMsg = `Created user @${this.newUserForm.username}.`;
      this.newUserForm = {
        username: '',
        email: '',
        display_name: '',
        password: '',
        role: 'agent',
        agent_type_slug: 'starter',
        is_active: true,
      };
      await this.loadAll();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to create user');
    } finally {
      this.creatingUser = false;
    }
  }

  async updateUserInline(user: AdminUser, patch: Record<string, unknown>): Promise<void> {
    this.bannerMsg = '';
    try {
      await this.api.updateAdminUser(user.user_id, patch);
      this.bannerType = 'success';
      this.bannerMsg = `Updated @${user.username}.`;
      await this.loadAll();
      this.plansChanged.emit();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to update user');
      await this.loadAll();
    }
  }

  openOverridesModal(u: AdminUser): void {
    this.overrideUser = u;
    const ov = u.custom_overrides;
    this.overrideForm = {
      storageMb:
        ov.custom_max_storage_bytes !== null
          ? Math.round(ov.custom_max_storage_bytes / (1024 * 1024))
          : null,
      maxShares: ov.custom_max_shared_downloads,
      maxThreads: ov.custom_max_threads_per_file,
      overridePlatforms: ov.custom_allowed_platforms !== null,
      platforms: new Set(ov.custom_allowed_platforms ?? u.allowed_platforms),
    };
  }

  toggleOverridePlatform(id: string): void {
    if (this.overrideForm.platforms.has(id)) {
      if (this.overrideForm.platforms.size > 1) {
        this.overrideForm.platforms.delete(id);
      }
    } else {
      this.overrideForm.platforms.add(id);
    }
  }

  async saveOverrides(): Promise<void> {
    if (!this.overrideUser) return;
    const payload: Record<string, unknown> = {
      custom_max_storage_bytes:
        this.overrideForm.storageMb !== null && String(this.overrideForm.storageMb).trim() !== ''
          ? Math.round(Number(this.overrideForm.storageMb) * 1024 * 1024)
          : null,
      custom_max_shared_downloads:
        this.overrideForm.maxShares !== null && String(this.overrideForm.maxShares).trim() !== ''
          ? Math.round(Number(this.overrideForm.maxShares))
          : null,
      custom_max_threads_per_file:
        this.overrideForm.maxThreads !== null && String(this.overrideForm.maxThreads).trim() !== ''
          ? Math.round(Number(this.overrideForm.maxThreads))
          : null,
      custom_allowed_platforms: this.overrideForm.overridePlatforms
        ? Array.from(this.overrideForm.platforms)
        : null,
    };

    try {
      await this.api.updateAdminUser(this.overrideUser.user_id, payload);
      this.bannerType = 'success';
      this.bannerMsg = `Saved custom overrides for @${this.overrideUser.username}.`;
      this.overrideUser = null;
      await this.loadAll();
      this.plansChanged.emit();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to save overrides');
    }
  }

  async clearAllOverrides(): Promise<void> {
    if (!this.overrideUser) return;
    try {
      await this.api.updateAdminUser(this.overrideUser.user_id, {
        custom_allowed_platforms: null,
        custom_max_storage_bytes: null,
        custom_max_shared_downloads: null,
        custom_max_recipients_per_download: null,
        custom_max_concurrent_jobs: null,
        custom_max_threads_per_file: null,
        custom_max_daily_downloads: null,
      });
      this.bannerType = 'success';
      this.bannerMsg = `Cleared custom overrides for @${this.overrideUser.username}.`;
      this.overrideUser = null;
      await this.loadAll();
      this.plansChanged.emit();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to clear overrides');
    }
  }

  async saveGlobalSettings(): Promise<void> {
    this.savingSettings = true;
    try {
      await this.api.updateAdminSettings(this.settingsForm);
      this.bannerType = 'success';
      this.bannerMsg = 'Updated global platform settings.';
      await this.loadAll();
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to save global settings');
    } finally {
      this.savingSettings = false;
    }
  }

  infraSecurityWarnings(overview: AdminOverview): string[] {
    return [
      ...(overview.database.security_warnings ?? []),
      ...(overview.cache.security_warnings ?? []),
    ];
  }

  formatDetails(details: Record<string, unknown>): string {
    try {
      return JSON.stringify(details);
    } catch {
      return '';
    }
  }
}
