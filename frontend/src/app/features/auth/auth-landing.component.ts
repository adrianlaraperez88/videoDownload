import { CommonModule } from '@angular/common';
import { Component, EventEmitter, Input, OnInit, Output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import {
  AgentTypePlan,
  AuthSessionResponse,
  DemoAccount,
} from '../../core/models/saas.models';
import { SaasApiService } from '../../core/services/saas-api.service';
import { formatBytes, formatUsd } from '../../core/utils/format';

@Component({
  selector: 'app-auth-landing',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="grid-2" style="align-items: start;">
      <div class="glass-card">
        <div class="card-header">
          <div>
            <h2 class="card-title">
              {{ mode === 'login' ? 'Sign In to VideoForge Cloud' : 'Create Agent Account' }}
            </h2>
            <p class="card-subtitle">
              Multi-tenant video orchestration, quota-enforced cloud storage &amp; secure team sharing.
            </p>
          </div>
          <div class="row-actions">
            <button
              type="button"
              class="btn btn-sm"
              [class.btn-primary]="mode === 'login'"
              (click)="setMode('login')"
            >
              Sign In
            </button>
            <button
              type="button"
              class="btn btn-sm"
              [class.btn-primary]="mode === 'register'"
              (click)="setMode('register')"
            >
              Create Account
            </button>
          </div>
        </div>

        @if (errorMsg) {
          <div class="alert-banner alert-error" style="margin-bottom: 14px;">
            <span>{{ errorMsg }}</span>
          </div>
        }

        @if (mode === 'login') {
          <form (ngSubmit)="submitLogin()" style="display: flex; flex-direction: column; gap: 14px;">
            <div class="field-group">
              <label class="field-label" for="login-username">Username or Email</label>
              <input
                id="login-username"
                class="input"
                type="text"
                name="username"
                [(ngModel)]="loginForm.username"
                placeholder="e.g. alex_pro or admin"
                required
              />
            </div>

            <div class="field-group">
              <label class="field-label" for="login-password">Password</label>
              <input
                id="login-password"
                class="input"
                type="password"
                name="password"
                [(ngModel)]="loginForm.password"
                placeholder="Enter your password"
                required
              />
            </div>

            <button type="submit" class="btn btn-primary" [disabled]="submitting">
              {{ submitting ? 'Signing in...' : 'Sign In to Workspace' }}
            </button>
          </form>
        } @else {
          <form (ngSubmit)="submitRegister()" style="display: flex; flex-direction: column; gap: 13px;">
            <div class="grid-2">
              <div class="field-group">
                <label class="field-label" for="reg-username">Username</label>
                <input
                  id="reg-username"
                  class="input"
                  type="text"
                  name="regUsername"
                  [(ngModel)]="registerForm.username"
                  placeholder="lowercase_agent"
                  required
                />
              </div>
              <div class="field-group">
                <label class="field-label" for="reg-display">Display Name</label>
                <input
                  id="reg-display"
                  class="input"
                  type="text"
                  name="regDisplay"
                  [(ngModel)]="registerForm.display_name"
                  placeholder="Jane Doe"
                />
              </div>
            </div>

            <div class="field-group">
              <label class="field-label" for="reg-email">Work Email</label>
              <input
                id="reg-email"
                class="input"
                type="email"
                name="regEmail"
                [(ngModel)]="registerForm.email"
                placeholder="jane@company.com"
                required
              />
            </div>

            <div class="grid-2">
              <div class="field-group">
                <label class="field-label" for="reg-password">Password (min 8 chars)</label>
                <input
                  id="reg-password"
                  class="input"
                  type="password"
                  name="regPassword"
                  [(ngModel)]="registerForm.password"
                  placeholder="StrongPass#2026"
                  required
                />
              </div>
              <div class="field-group">
                <label class="field-label" for="reg-plan">Agent Plan Tier</label>
                <select
                  id="reg-plan"
                  class="select"
                  name="regPlan"
                  [(ngModel)]="registerForm.agent_type_slug"
                >
                  @for (plan of plans; track plan.slug) {
                    <option [value]="plan.slug">
                      {{ plan.name }} ({{ formatUsd(plan.price_monthly_usd) }}/mo)
                    </option>
                  }
                </select>
              </div>
            </div>

            <button type="submit" class="btn btn-emerald" [disabled]="submitting">
              {{ submitting ? 'Creating account...' : 'Create Agent Account & Launch' }}
            </button>
          </form>
        }
      </div>

      <div class="glass-card">
        <div class="card-header">
          <div>
            <h2 class="card-title">1-Click Demo Account Quick Switcher</h2>
            <p class="card-subtitle">
              Test RBAC roles, platform locks, storage quotas, and admin controls instantly.
            </p>
          </div>
          <span class="badge badge-cyan">Live Sandbox</span>
        </div>

        @if (demoAccounts.length === 0) {
          <p class="muted" style="margin: 0;">
            Demo quick-login buttons are disabled on this server. Sign in with your registered credentials.
          </p>
        } @else {
          <div style="display: flex; flex-direction: column; gap: 10px;">
            @for (acc of demoAccounts; track acc.username) {
              <div
                style="display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 14px; border-radius: 12px; background: rgba(2, 6, 23, 0.55); border: 1px solid rgba(148, 163, 184, 0.14); flex-wrap: wrap;"
              >
                <div>
                  <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                    <strong>{{ acc.display_name }}</strong>
                    <span class="badge badge-indigo">{{ acc.agent_type_name }}</span>
                    <span class="badge">{{ acc.role }}</span>
                  </div>
                  <div class="muted mono" style="font-size: 12px; margin-top: 3px;">
                    &#64;{{ acc.username }}
                  </div>
                </div>
                <button
                  type="button"
                  class="btn btn-sm btn-primary"
                  [disabled]="submitting"
                  (click)="quickLogin(acc)"
                >
                  Sign In as {{ acc.username }}
                </button>
              </div>
            }
          </div>
        }
      </div>
    </div>

    <div class="glass-card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Commercial Agent Plans — Ready-to-Sale Tiers</h2>
          <p class="card-subtitle">
            Every tier enforces dedicated storage quotas, thread concurrency, share limits, and platform access.
          </p>
        </div>
      </div>

      <div class="grid-4">
        @for (plan of plans; track plan.slug) {
          <div
            class="kpi-card"
            [style.borderColor]="plan.is_featured ? 'rgba(99, 102, 241, 0.55)' : ''"
          >
            <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px;">
              <strong>{{ plan.name }}</strong>
              @if (plan.badge_text) {
                <span class="badge" [class.badge-indigo]="plan.is_featured">{{ plan.badge_text }}</span>
              }
            </div>
            <div class="kpi-value" style="margin-top: 4px;">
              {{ formatUsd(plan.price_monthly_usd) }}
              <span class="muted" style="font-size: 12px; font-weight: 500;">/mo</span>
            </div>
            <div class="kpi-sub" style="min-height: 36px;">{{ plan.description }}</div>
            <div style="margin-top: 8px; display: flex; flex-direction: column; gap: 4px; font-size: 12px;">
              <div>Storage: <strong>{{ formatBytes(plan.max_storage_bytes) }}</strong></div>
              <div>Platforms: <strong>{{ plan.allowed_platforms.length }} / 16</strong></div>
              <div>Speed: <strong>{{ plan.max_threads_per_file }} threads/file</strong></div>
              <div>Sharing: <strong>{{ plan.max_shared_downloads }} shares</strong></div>
            </div>
          </div>
        }
      </div>
    </div>
  `,
})
export class AuthLandingComponent implements OnInit {
  @Input() plans: AgentTypePlan[] = [];
  @Output() authenticated = new EventEmitter<AuthSessionResponse>();

  mode: 'login' | 'register' = 'login';
  demoAccounts: DemoAccount[] = [];
  submitting = false;
  errorMsg = '';

  loginForm = {
    username: '',
    password: '',
  };

  registerForm = {
    username: '',
    email: '',
    password: '',
    display_name: '',
    agent_type_slug: 'starter',
  };

  readonly formatBytes = formatBytes;
  readonly formatUsd = formatUsd;

  constructor(private readonly api: SaasApiService) {}

  async ngOnInit(): Promise<void> {
    try {
      const res = await this.api.getDemoAccounts();
      this.demoAccounts = res.accounts ?? [];
    } catch {
      this.demoAccounts = [];
    }
  }

  setMode(next: 'login' | 'register'): void {
    this.mode = next;
    this.errorMsg = '';
  }

  async submitLogin(): Promise<void> {
    this.errorMsg = '';
    this.submitting = true;
    try {
      const session = await this.api.login(this.loginForm.username, this.loginForm.password);
      this.authenticated.emit(session);
    } catch (err) {
      this.errorMsg = this.api.extractErrorMessage(err, 'Unable to sign in');
    } finally {
      this.submitting = false;
    }
  }

  async submitRegister(): Promise<void> {
    this.errorMsg = '';
    this.submitting = true;
    try {
      const session = await this.api.register(this.registerForm);
      this.authenticated.emit(session);
    } catch (err) {
      this.errorMsg = this.api.extractErrorMessage(err, 'Registration failed');
    } finally {
      this.submitting = false;
    }
  }

  async quickLogin(acc: DemoAccount): Promise<void> {
    this.errorMsg = '';
    this.submitting = true;
    try {
      const session = await this.api.demoLogin(acc.username);
      this.authenticated.emit(session);
    } catch (err) {
      this.errorMsg = this.api.extractErrorMessage(err, 'Quick login failed');
    } finally {
      this.submitting = false;
    }
  }
}
