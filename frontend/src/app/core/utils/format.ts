import { ALL_PLATFORMS, PlatformMeta } from '../models/saas.models';

const PLATFORM_MAP = new Map<string, PlatformMeta>(
  ALL_PLATFORMS.map((p) => [p.id, p])
);

export function getPlatformMeta(platformId: string | null | undefined): PlatformMeta {
  const key = (platformId ?? '').toLowerCase();
  return (
    PLATFORM_MAP.get(key) ?? {
      id: 'direct_media',
      label: key ? key.toUpperCase() : 'MEDIA',
      color: '#cbd5e1',
      bgColor: 'rgba(100, 116, 139, 0.2)',
      borderColor: 'rgba(148, 163, 184, 0.4)',
    }
  );
}

export function formatBytes(bytes: number | null | undefined): string {
  const val = Math.max(0, Number(bytes || 0));
  if (val === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let scaled = val;
  while (scaled >= 1024 && idx < units.length - 1) {
    scaled /= 1024;
    idx += 1;
  }
  const decimals = idx === 0 ? 0 : scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2;
  return `${scaled.toFixed(decimals)} ${units[idx]}`;
}

export function formatSpeed(bps: number | null | undefined): string {
  const val = Math.max(0, Number(bps || 0));
  if (val <= 0) return '0 B/s';
  return `${formatBytes(val)}/s`;
}

export function formatEpoch(epochSec: number | null | undefined): string {
  if (!epochSec || !Number.isFinite(epochSec)) return '—';
  return new Date(epochSec * 1000).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatUsd(amount: number | null | undefined): string {
  const val = Number(amount || 0);
  if (val === 0) return '$0';
  return Number.isInteger(val) ? `$${val.toLocaleString()}` : `$${val.toFixed(2)}`;
}
