import { CommonModule } from '@angular/common';
import { Component, EventEmitter, Input, Output } from '@angular/core';
import {
  ALL_PLATFORMS,
  AgentTypePlan,
  EffectivePolicy,
  QuotaSummary,
} from '../../core/models/saas.models';
import { SaasApiService } from '../../core/services/saas-api.service';
import { formatBytes, formatUsd, getPlatformMeta } from '../../core/utils/format';

@Component({
  selector: 'app-storefront',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="glass-card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Plans &amp; Pricing Storefront — Ready to Sale by User Type</h2>
          <p class="card-subtitle">
            Switch your Agent Type at any time. Platform access, thread velocity, storage quota, and sharing caps update immediately.
          </p>
        </div>

        <div class="row-actions">
          <button
            type="button"
            class="btn btn-sm"
            [class.btn-primary]="billingCycle === 'monthly'"
            (click)="billingCycle = 'monthly'"
          >
            Monthly Billing
          </button>
          <button
            type="button"
            class="btn btn-sm"
            [class.btn-emerald]="billingCycle === 'annual'"
            (click)="billingCycle = 'annual'"
          >
            Annual Billing (Save ~20%)
          </button>
        </div>
      </div>

      @if (bannerMsg) {
        <div
          class="alert-banner"
          [class.alert-error]="bannerType === 'error'"
          [class.alert-success]="bannerType === 'success'"
          style="margin-bottom: 16px;"
        >
          <span>{{ bannerMsg }}</span>
        </div>
      }

      <div class="grid-4">
        @for (plan of plans; track plan.slug) {
          <div
            class="glass-card"
            style="display: flex; flex-direction: column; justify-content: space-between; gap: 14px;"
            [style.borderColor]="
              isCurrentPlan(plan)
                ? 'rgba(52, 211, 153, 0.65)'
                : plan.is_featured
                  ? 'rgba(99, 102, 241, 0.6)'
                  : ''
            "
          >
            <div>
              <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;">
                <h3 style="margin: 0; font-size: 17px;">{{ plan.name }}</h3>
                @if (isCurrentPlan(plan)) {
                  <span class="badge badge-emerald">Current Plan</span>
                } @else if (plan.badge_text) {
                  <span class="badge badge-indigo">{{ plan.badge_text }}</span>
                }
              </div>

              <p class="muted" style="font-size: 12px; margin: 6px 0 12px;">
                {{ plan.tagline || plan.description }}
              </p>

              <div style="display: flex; align-items: baseline; gap: 6px; margin-bottom: 12px;">
                <span style="font-size: 28px; font-weight: 800;">
                  {{ formatUsd(billingCycle === 'annual' ? plan.price_annual_usd : plan.price_monthly_usd) }}
                </span>
                <span class="muted">/{{ billingCycle === 'annual' ? 'year' : 'month' }}</span>
              </div>

              <p class="muted" style="font-size: 12px; margin: 0 0 12px;">
                {{ plan.description }}
              </p>

              <div
                style="display: flex; flex-direction: column; gap: 6px; padding: 10px 12px; border-radius: 10px; background: rgba(2, 6, 23, 0.5); border: 1px solid rgba(148, 163, 184, 0.12); font-size: 12px;"
              >
                <div>Storage Limit: <strong>{{ formatBytes(plan.max_storage_bytes) }}</strong></div>
                <div>
                  Share Quota:
                  <strong>{{ plan.max_shared_downloads }} shares</strong>
                  ({{ plan.max_recipients_per_download }} recipients/file)
                </div>
                <div>
                  Concurrency:
                  <strong>{{ plan.max_threads_per_file }} threads/file</strong> ·
                  {{ plan.max_concurrent_jobs }} jobs
                </div>
                <div>Daily Cap: <strong>{{ plan.max_daily_downloads }} downloads/day</strong></div>
                <div>Retention: <strong>{{ plan.retention_days }} days</strong></div>
              </div>

              <div style="margin-top: 12px;">
                <div class="field-label" style="margin-bottom: 6px;">
                  Unlocked Platforms ({{ plan.allowed_platforms.length }}/{{ allPlatforms.length }})
                </div>
                <div style="display: flex; flex-wrap: wrap; gap: 5px;">
                  @for (pid of plan.allowed_platforms; track pid) {
                    <span
                      class="badge"
                      [style.color]="getPlatformMeta(pid).color"
                      [style.background]="getPlatformMeta(pid).bgColor"
                      [style.borderColor]="getPlatformMeta(pid).borderColor"
                    >
                      {{ getPlatformMeta(pid).label }}
                    </span>
                  }
                </div>
              </div>
            </div>

            <button
              type="button"
              class="btn"
              [class.btn-emerald]="!isCurrentPlan(plan) && plan.is_featured"
              [class.btn-primary]="!isCurrentPlan(plan) && !plan.is_featured"
              [disabled]="isCurrentPlan(plan) || busySlug === plan.slug"
              (click)="subscribe(plan)"
            >
              @if (isCurrentPlan(plan)) {
                Active Agent Plan
              } @else if (busySlug === plan.slug) {
                Activating Plan...
              } @else {
                Upgrade / Switch to {{ plan.name }}
              }
            </button>
          </div>
        }
      </div>
    </div>
  `,
})
export class StorefrontComponent {
  @Input({ required: true }) user!: EffectivePolicy;
  @Input() plans: AgentTypePlan[] = [];
  @Output() planChanged = new EventEmitter<{ user: EffectivePolicy; quota: QuotaSummary }>();

  billingCycle: 'monthly' | 'annual' = 'monthly';
  busySlug = '';
  bannerMsg = '';
  bannerType: 'success' | 'error' = 'success';

  readonly allPlatforms = ALL_PLATFORMS;
  readonly formatBytes = formatBytes;
  readonly formatUsd = formatUsd;
  readonly getPlatformMeta = getPlatformMeta;

  constructor(private readonly api: SaasApiService) {}

  isCurrentPlan(plan: AgentTypePlan): boolean {
    return this.user.agent_type_slug === plan.slug;
  }

  async subscribe(plan: AgentTypePlan): Promise<void> {
    this.bannerMsg = '';
    this.busySlug = plan.slug;
    try {
      const res = await this.api.subscribePlan(plan.slug, this.billingCycle);
      this.bannerType = 'success';
      this.bannerMsg = `Switched to '${res.user.agent_type_name}' (${this.billingCycle} billing). Your workspace entitlements are live.`;
      this.planChanged.emit({ user: res.user, quota: res.quota });
    } catch (err) {
      this.bannerType = 'error';
      this.bannerMsg = this.api.extractErrorMessage(err, 'Failed to switch plan');
    } finally {
      this.busySlug = '';
    }
  }
}
