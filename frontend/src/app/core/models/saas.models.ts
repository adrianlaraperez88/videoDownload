export type PlatformId =
  | 'youtube'
  | 'facebook'
  | 'instagram'
  | 'tiktok'
  | 'twitter_x'
  | 'vimeo'
  | 'twitch'
  | 'reddit'
  | 'linkedin'
  | 'pinterest'
  | 'threads'
  | 'bilibili'
  | 'kick'
  | 'rumble'
  | 'dailymotion'
  | 'direct_media';

export interface PlatformMeta {
  id: PlatformId;
  label: string;
  color: string;
  bgColor: string;
  borderColor: string;
}

export const ALL_PLATFORMS: readonly PlatformMeta[] = [
  { id: 'youtube', label: 'YouTube', color: '#fca5a5', bgColor: 'rgba(239, 68, 68, 0.16)', borderColor: 'rgba(239, 68, 68, 0.4)' },
  { id: 'facebook', label: 'Facebook', color: '#93c5fd', bgColor: 'rgba(59, 130, 246, 0.16)', borderColor: 'rgba(59, 130, 246, 0.4)' },
  { id: 'instagram', label: 'Instagram', color: '#f9a8d4', bgColor: 'rgba(236, 72, 153, 0.16)', borderColor: 'rgba(236, 72, 153, 0.4)' },
  { id: 'tiktok', label: 'TikTok', color: '#67e8f9', bgColor: 'rgba(6, 182, 212, 0.16)', borderColor: 'rgba(6, 182, 212, 0.4)' },
  { id: 'twitter_x', label: 'X / Twitter', color: '#e2e8f0', bgColor: 'rgba(148, 163, 184, 0.18)', borderColor: 'rgba(148, 163, 184, 0.42)' },
  { id: 'vimeo', label: 'Vimeo', color: '#7dd3fc', bgColor: 'rgba(14, 165, 233, 0.16)', borderColor: 'rgba(14, 165, 233, 0.4)' },
  { id: 'twitch', label: 'Twitch', color: '#c4b5fd', bgColor: 'rgba(139, 92, 246, 0.18)', borderColor: 'rgba(139, 92, 246, 0.42)' },
  { id: 'reddit', label: 'Reddit', color: '#fdba74', bgColor: 'rgba(249, 115, 22, 0.16)', borderColor: 'rgba(249, 115, 22, 0.4)' },
  { id: 'linkedin', label: 'LinkedIn', color: '#60a5fa', bgColor: 'rgba(37, 99, 235, 0.18)', borderColor: 'rgba(37, 99, 235, 0.42)' },
  { id: 'pinterest', label: 'Pinterest', color: '#fda4af', bgColor: 'rgba(244, 63, 94, 0.16)', borderColor: 'rgba(244, 63, 94, 0.4)' },
  { id: 'threads', label: 'Threads', color: '#cbd5e1', bgColor: 'rgba(100, 116, 139, 0.2)', borderColor: 'rgba(148, 163, 184, 0.42)' },
  { id: 'bilibili', label: 'Bilibili', color: '#f472b6', bgColor: 'rgba(219, 39, 119, 0.16)', borderColor: 'rgba(219, 39, 119, 0.4)' },
  { id: 'kick', label: 'Kick', color: '#86efac', bgColor: 'rgba(34, 197, 94, 0.16)', borderColor: 'rgba(34, 197, 94, 0.4)' },
  { id: 'rumble', label: 'Rumble', color: '#bef264', bgColor: 'rgba(132, 204, 22, 0.16)', borderColor: 'rgba(132, 204, 22, 0.4)' },
  { id: 'dailymotion', label: 'Dailymotion', color: '#a5b4fc', bgColor: 'rgba(99, 102, 241, 0.16)', borderColor: 'rgba(99, 102, 241, 0.4)' },
  { id: 'direct_media', label: 'Direct CDN', color: '#6ee7b7', bgColor: 'rgba(16, 185, 129, 0.16)', borderColor: 'rgba(16, 185, 129, 0.4)' },
] as const;

export interface EffectivePolicy {
  user_id: string;
  username: string;
  display_name: string;
  email: string;
  role: 'admin' | 'manager' | 'agent' | 'viewer' | string;
  agent_type_slug: string;
  agent_type_name: string;
  allowed_platforms: string[];
  max_storage_bytes: number;
  can_share_downloads: boolean;
  max_shared_downloads: number;
  max_recipients_per_download: number;
  max_concurrent_jobs: number;
  max_threads_per_file: number;
  max_daily_downloads: number;
  retention_days: number;
  price_monthly_usd: number;
  price_annual_usd: number;
  has_custom_overrides: boolean;
}

export interface QuotaSummary {
  used_storage_bytes: number;
  reserved_storage_bytes: number;
  total_accounted_bytes: number;
  max_storage_bytes: number;
  remaining_storage_bytes: number;
  storage_percent: number;
  active_shared_downloads: number;
  max_shared_downloads: number;
  remaining_shared_downloads: number;
  daily_downloads_used: number;
  max_daily_downloads: number;
}

export interface SegmentProgress {
  segment_index: number;
  start_byte: number;
  end_byte: number;
  downloaded_bytes: number;
  status: string;
  thread_name: string;
  total_bytes: number;
  progress_percent: number;
}

export interface DownloadJob {
  job_id: string;
  url: string;
  platform: string;
  title: string | null;
  status: 'queued' | 'running' | 'merging' | 'completed' | 'failed' | 'cancelled' | string;
  total_bytes: number;
  downloaded_bytes: number;
  progress_percent: number;
  speed_bps: number;
  eta_seconds: number | null;
  threads_allocated: number;
  output_path: string | null;
  file_name: string | null;
  sha256: string | null;
  error_message: string | null;
  segments: SegmentProgress[];
  created_at: number;
  updated_at: number;
  owner_id?: string | null;
  owner_username?: string | null;
  file_deleted?: boolean;
  active_share_count?: number;
  is_shared?: boolean;
  share_id?: string;
  share_note?: string;
  access_count?: number;
  share_expires_at?: number | null;
  shared_at?: number;
  shared_by_username?: string;
  shared_by_display_name?: string;
}

export interface JobsResponse {
  jobs: DownloadJob[];
  my_jobs?: DownloadJob[];
  shared_with_me?: DownloadJob[];
  stats: {
    total_jobs: number;
    queued: number;
    running: number;
    merging: number;
    completed: number;
    failed: number;
    cancelled: number;
    total_speed_bps: number;
    max_concurrent_jobs: number;
    max_threads_per_file: number;
    per_domain_limit: number;
    active_per_domain: Record<string, number>;
  };
  user?: EffectivePolicy;
  quota?: QuotaSummary;
  demo_enabled: boolean;
}

export interface ShareItem {
  share_id: string;
  job_id: string;
  job_title: string | null;
  platform: string;
  file_name: string | null;
  file_size_bytes: number;
  file_deleted?: boolean;
  sha256?: string | null;
  recipient_id?: string;
  recipient_username?: string;
  recipient_display_name?: string;
  owner_id?: string;
  owner_username?: string;
  owner_display_name?: string;
  note: string;
  access_count: number;
  is_revoked?: boolean;
  is_expired?: boolean;
  expires_at: number | null;
  created_at: number;
  revoked_at?: number | null;
}

export interface SharesListResponse {
  outbound: ShareItem[];
  inbound: ShareItem[];
  quota: {
    used: number;
    max: number;
    max_recipients_per_download: number;
  };
}

export interface DirectoryUser {
  user_id: string;
  username: string;
  display_name: string;
  agent_type_slug: string;
  role: string;
}

export interface AgentTypePlan {
  slug: string;
  name: string;
  tagline: string;
  badge_text: string;
  description: string;
  price_monthly_usd: number;
  price_annual_usd: number;
  allowed_platforms: string[];
  max_storage_bytes: number;
  can_share_downloads: boolean;
  max_shared_downloads: number;
  max_recipients_per_download: number;
  max_concurrent_jobs: number;
  max_threads_per_file: number;
  max_daily_downloads: number;
  retention_days: number;
  is_active_for_sale: boolean;
  is_featured: boolean;
  sort_order: number;
  created_at?: number;
  updated_at?: number;
  subscriber_count?: number;
}

export interface PublicInfraHealth {
  engine: string;
  connected: boolean;
}

export interface DatabaseHealth {
  engine: string;
  connected: boolean;
  location: string;
  tls_enabled?: boolean;
  sslmode?: string | null;
  is_remote?: boolean;
  connect_timeout_sec?: number;
  security_warnings?: string[];
}

export interface CacheHealth {
  engine: string;
  connected: boolean;
  configured_url: string | null;
  latency_ms: number;
  hits: number;
  misses: number;
  tls_enabled?: boolean;
  auth_configured?: boolean;
  allow_fallback?: boolean;
  is_remote?: boolean;
  security_warnings?: string[];
}

export interface HealthStatus {
  status: string;
  require_auth: boolean;
  demo_enabled: boolean;
  database: PublicInfraHealth;
  cache: PublicInfraHealth;
}

export interface DemoAccount {
  username: string;
  role: string;
  agent_type_slug: string;
  agent_type_name: string;
  display_name: string;
}

export interface AuthSessionResponse {
  token: string;
  expires_at: number;
  user: EffectivePolicy;
  quota: QuotaSummary;
}

export type AuthResponse = AuthSessionResponse;

export interface AdminOverview {
  total_users: number;
  active_users: number;
  total_jobs: number;
  completed_jobs: number;
  active_jobs: number;
  total_storage_used_bytes: number;
  total_storage_reserved_bytes: number;
  total_storage_allocated_bytes: number;
  total_active_shares: number;
  mrr_usd: number;
  arr_usd: number;
  subscribers_by_plan: Array<{
    slug: string;
    name: string;
    user_count: number;
    price_monthly_usd: number;
    mrr_usd: number;
    is_active_for_sale: boolean;
  }>;
  database: DatabaseHealth;
  cache: CacheHealth;
  settings: Record<string, string>;
}

export interface AdminCustomOverrides {
  custom_allowed_platforms: string[] | null;
  custom_max_storage_bytes: number | null;
  custom_max_shared_downloads: number | null;
  custom_max_recipients_per_download: number | null;
  custom_max_concurrent_jobs: number | null;
  custom_max_threads_per_file: number | null;
  custom_max_daily_downloads: number | null;
}

export interface AdminUser extends EffectivePolicy {
  is_active: boolean;
  created_at: number;
  updated_at: number;
  last_login_at: number | null;
  quota: QuotaSummary;
  custom_overrides: AdminCustomOverrides;
}

export interface AuditLogItem {
  log_id: string;
  actor_id: string | null;
  actor_username: string | null;
  action: string;
  target_type: string;
  target_id: string;
  details: Record<string, unknown>;
  ip_address: string;
  created_at: number;
}
