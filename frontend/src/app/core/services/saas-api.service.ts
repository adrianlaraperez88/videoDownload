import { HttpClient, HttpErrorResponse, HttpHeaders } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import {
  AdminOverview,
  AdminUser,
  AgentTypePlan,
  AuditLogItem,
  AuthSessionResponse,
  DemoAccount,
  DirectoryUser,
  DownloadJob,
  EffectivePolicy,
  HealthStatus,
  JobsResponse,
  QuotaSummary,
  ShareItem,
  SharesListResponse,
} from '../models/saas.models';

export const TOKEN_STORAGE_KEY = 'vd_saas_token';

@Injectable({ providedIn: 'root' })
export class SaasApiService {
  constructor(private readonly http: HttpClient) {}

  getToken(): string | null {
    try {
      return localStorage.getItem(TOKEN_STORAGE_KEY);
    } catch {
      return null;
    }
  }

  setToken(token: string | null): void {
    try {
      if (token && token.trim()) {
        localStorage.setItem(TOKEN_STORAGE_KEY, token.trim());
      } else {
        localStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage failures in restricted contexts
    }
  }

  private buildHeaders(isPost = false): HttpHeaders {
    let headers = new HttpHeaders();
    if (isPost) {
      headers = headers.set('Content-Type', 'application/json');
    }
    const token = this.getToken();
    if (token) {
      headers = headers.set('Authorization', `Bearer ${token}`);
    }
    return headers;
  }

  extractErrorMessage(err: unknown, fallback = 'Request failed'): string {
    if (err instanceof HttpErrorResponse) {
      if (err.error && typeof err.error === 'object' && 'error' in err.error) {
        return String((err.error as { error: unknown }).error);
      }
      if (typeof err.error === 'string' && err.error.trim()) {
        return err.error;
      }
      return err.message || fallback;
    }
    if (err instanceof Error) {
      return err.message;
    }
    return fallback;
  }

  getHealth(): Promise<HealthStatus> {
    return firstValueFrom(
      this.http.get<HealthStatus>('/api/health', { headers: this.buildHeaders(false) })
    );
  }

  getDemoAccounts(): Promise<{ accounts: DemoAccount[] }> {
    return firstValueFrom(
      this.http.get<{ accounts: DemoAccount[] }>('/api/auth/demo-accounts', {
        headers: this.buildHeaders(false),
      })
    );
  }

  async login(username: string, password: string): Promise<AuthSessionResponse> {
    const res = await firstValueFrom(
      this.http.post<AuthSessionResponse>(
        '/api/auth/login',
        { username, password },
        { headers: this.buildHeaders(true) }
      )
    );
    this.setToken(res.token);
    return res;
  }

  async demoLogin(username: string): Promise<AuthSessionResponse> {
    const res = await firstValueFrom(
      this.http.post<AuthSessionResponse>(
        '/api/auth/demo-login',
        { username },
        { headers: this.buildHeaders(true) }
      )
    );
    this.setToken(res.token);
    return res;
  }

  async register(payload: {
    username: string;
    email: string;
    password: string;
    display_name: string;
    agent_type_slug: string;
  }): Promise<AuthSessionResponse> {
    const res = await firstValueFrom(
      this.http.post<AuthSessionResponse>('/api/auth/register', payload, {
        headers: this.buildHeaders(true),
      })
    );
    this.setToken(res.token);
    return res;
  }

  async logout(): Promise<void> {
    try {
      await firstValueFrom(
        this.http.post<{ logged_out: boolean }>(
          '/api/auth/logout',
          {},
          { headers: this.buildHeaders(true) }
        )
      );
    } finally {
      this.setToken(null);
    }
  }

  getMe(): Promise<{ user: EffectivePolicy; quota: QuotaSummary }> {
    return firstValueFrom(
      this.http.get<{ user: EffectivePolicy; quota: QuotaSummary }>('/api/auth/me', {
        headers: this.buildHeaders(false),
      })
    );
  }

  getJobs(): Promise<JobsResponse> {
    return firstValueFrom(
      this.http.get<JobsResponse>('/api/jobs', { headers: this.buildHeaders(false) })
    );
  }

  createJobs(
    payload:
      | { url: string; title?: string; threads?: number }
      | { items: Array<{ url: string; title?: string; threads?: number }> }
  ): Promise<{ jobs: DownloadJob[] }> {
    return firstValueFrom(
      this.http.post<{ jobs: DownloadJob[] }>('/api/jobs', payload, {
        headers: this.buildHeaders(true),
      })
    );
  }

  cancelJob(jobId: string): Promise<{ cancelled: boolean; job: DownloadJob | null }> {
    return firstValueFrom(
      this.http.post<{ cancelled: boolean; job: DownloadJob | null }>(
        `/api/jobs/${encodeURIComponent(jobId)}/cancel`,
        {},
        { headers: this.buildHeaders(true) }
      )
    );
  }

  deleteJob(jobId: string): Promise<{
    job_id: string;
    file_deleted: boolean;
    reclaimed_bytes: number;
    quota: QuotaSummary;
  }> {
    return firstValueFrom(
      this.http.post<{
        job_id: string;
        file_deleted: boolean;
        reclaimed_bytes: number;
        quota: QuotaSummary;
      }>(`/api/jobs/${encodeURIComponent(jobId)}/delete`, {}, { headers: this.buildHeaders(true) })
    );
  }

  openFolder(jobId?: string): Promise<{
    opened: boolean;
    directory: string;
    selected_file: string | null;
  }> {
    const endpoint = jobId
      ? `/api/jobs/${encodeURIComponent(jobId)}/open-folder`
      : '/api/open-folder';
    return firstValueFrom(
      this.http.post<{
        opened: boolean;
        directory: string;
        selected_file: string | null;
      }>(endpoint, {}, { headers: this.buildHeaders(true) })
    );
  }

  fetchJobFileBlob(jobId: string): Promise<Blob> {
    return firstValueFrom(
      this.http.get(`/api/jobs/${encodeURIComponent(jobId)}/file`, {
        headers: this.buildHeaders(false),
        responseType: 'blob',
      })
    );
  }

  shareJob(
    jobId: string,
    payload: { recipient: string; note?: string; expires_in_hours?: number | null }
  ): Promise<{ share: ShareItem }> {
    const body: Record<string, unknown> = {
      recipient: payload.recipient,
      note: payload.note ?? '',
    };
    if (payload.expires_in_hours !== null && payload.expires_in_hours !== undefined) {
      body['expires_in_hours'] = payload.expires_in_hours;
    }
    return firstValueFrom(
      this.http.post<{ share: ShareItem }>(
        `/api/jobs/${encodeURIComponent(jobId)}/share`,
        body,
        { headers: this.buildHeaders(true) }
      )
    );
  }

  getShares(): Promise<SharesListResponse> {
    return firstValueFrom(
      this.http.get<SharesListResponse>('/api/shares', { headers: this.buildHeaders(false) })
    );
  }

  revokeShare(shareId: string): Promise<{ share: ShareItem }> {
    return firstValueFrom(
      this.http.post<{ share: ShareItem }>(
        `/api/shares/${encodeURIComponent(shareId)}/revoke`,
        {},
        { headers: this.buildHeaders(true) }
      )
    );
  }

  getUserDirectory(): Promise<{ users: DirectoryUser[] }> {
    return firstValueFrom(
      this.http.get<{ users: DirectoryUser[] }>('/api/users/directory', {
        headers: this.buildHeaders(false),
      })
    );
  }

  seedDemo(): Promise<{ jobs: DownloadJob[] }> {
    return firstValueFrom(
      this.http.post<{ jobs: DownloadJob[] }>(
        '/api/demo/seed',
        {},
        { headers: this.buildHeaders(true) }
      )
    );
  }

  getCatalogPlans(): Promise<{ plans: AgentTypePlan[] }> {
    return firstValueFrom(
      this.http.get<{ plans: AgentTypePlan[] }>('/api/catalog/plans', {
        headers: this.buildHeaders(false),
      })
    );
  }

  subscribePlan(
    agentTypeSlug: string,
    billingCycle: 'monthly' | 'annual'
  ): Promise<{
    user: EffectivePolicy;
    subscription: Record<string, unknown>;
    quota: QuotaSummary;
  }> {
    return firstValueFrom(
      this.http.post<{
        user: EffectivePolicy;
        subscription: Record<string, unknown>;
        quota: QuotaSummary;
      }>(
        '/api/billing/subscribe',
        { agent_type_slug: agentTypeSlug, billing_cycle: billingCycle },
        { headers: this.buildHeaders(true) }
      )
    );
  }

  getAdminOverview(): Promise<AdminOverview> {
    return firstValueFrom(
      this.http.get<AdminOverview>('/api/admin/overview', {
        headers: this.buildHeaders(false),
      })
    );
  }

  getAdminAgentTypes(): Promise<{ agent_types: AgentTypePlan[] }> {
    return firstValueFrom(
      this.http.get<{ agent_types: AgentTypePlan[] }>('/api/admin/agent-types', {
        headers: this.buildHeaders(false),
      })
    );
  }

  upsertAdminAgentType(payload: Partial<AgentTypePlan>): Promise<{ agent_type: AgentTypePlan }> {
    return firstValueFrom(
      this.http.post<{ agent_type: AgentTypePlan }>('/api/admin/agent-types', payload, {
        headers: this.buildHeaders(true),
      })
    );
  }

  getAdminUsers(): Promise<{ users: AdminUser[] }> {
    return firstValueFrom(
      this.http.get<{ users: AdminUser[] }>('/api/admin/users', {
        headers: this.buildHeaders(false),
      })
    );
  }

  createAdminUser(payload: {
    username: string;
    email: string;
    display_name: string;
    password: string;
    role: string;
    agent_type_slug: string;
    is_active: boolean;
  }): Promise<{ user: AdminUser }> {
    return firstValueFrom(
      this.http.post<{ user: AdminUser }>('/api/admin/users', payload, {
        headers: this.buildHeaders(true),
      })
    );
  }

  updateAdminUser(userId: string, payload: Record<string, unknown>): Promise<{ user: AdminUser }> {
    return firstValueFrom(
      this.http.post<{ user: AdminUser }>(
        `/api/admin/users/${encodeURIComponent(userId)}`,
        payload,
        { headers: this.buildHeaders(true) }
      )
    );
  }

  getAdminAuditLogs(limit = 100): Promise<{ logs: AuditLogItem[] }> {
    return firstValueFrom(
      this.http.get<{ logs: AuditLogItem[] }>(`/api/admin/audit-logs?limit=${limit}`, {
        headers: this.buildHeaders(false),
      })
    );
  }

  updateAdminSettings(payload: Record<string, unknown>): Promise<{ settings: Record<string, string> }> {
    return firstValueFrom(
      this.http.post<{ settings: Record<string, string> }>('/api/admin/settings', payload, {
        headers: this.buildHeaders(true),
      })
    );
  }
}
