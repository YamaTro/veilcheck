/**
 * Resource Timing delta monitor for proving Zero-Trust offline execution.
 * Measures HTTP/HTTPS network entries recorded by the browser between scan start and scan end.
 */

export interface ResourceEntryLike {
  readonly name: string;
  readonly transferSize?: number;
  readonly encodedBodySize?: number;
}

export interface NetworkSnapshot {
  readonly entryCount: number;
}

export interface NetworkDelta {
  readonly requests: number;
  readonly bytes: number;
  readonly urls: readonly string[];
}

function isNetworkUrl(url: string): boolean {
  const lower = url.trim().toLowerCase();
  if (
    lower.startsWith('data:') ||
    lower.startsWith('blob:') ||
    lower.startsWith('about:') ||
    lower.startsWith('chrome-extension:')
  ) {
    return false;
  }
  return lower.length > 0;
}

export function getBrowserResourceEntries(): readonly ResourceEntryLike[] {
  if (
    typeof performance === 'undefined' ||
    typeof performance.getEntriesByType !== 'function'
  ) {
    return [];
  }
  return performance.getEntriesByType('resource') as unknown as ResourceEntryLike[];
}

export function takeNetworkSnapshot(
  entries: readonly ResourceEntryLike[] = getBrowserResourceEntries(),
): NetworkSnapshot {
  return { entryCount: entries.length };
}

export function computeNetworkDelta(
  before: NetworkSnapshot,
  entries: readonly ResourceEntryLike[] = getBrowserResourceEntries(),
): NetworkDelta {
  const startIndex = Math.max(0, Math.min(before.entryCount, entries.length));
  const added = entries.slice(startIndex).filter((e) => isNetworkUrl(e.name));

  let bytes = 0;
  const urls: string[] = [];
  for (const entry of added) {
    urls.push(entry.name);
    const size =
      typeof entry.transferSize === 'number' && Number.isFinite(entry.transferSize)
        ? entry.transferSize
        : typeof entry.encodedBodySize === 'number' &&
            Number.isFinite(entry.encodedBodySize)
          ? entry.encodedBodySize
          : 0;
    bytes += Math.max(0, size);
  }

  return {
    requests: added.length,
    bytes,
    urls,
  };
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatLastScanNetwork(delta: NetworkDelta | null): string {
  if (!delta) {
    return 'Scan network requests: waiting for a completed scan';
  }
  return `Last scan network requests: ${delta.requests} (${formatBytes(delta.bytes)})`;
}
