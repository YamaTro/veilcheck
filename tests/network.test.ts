import { describe, expect, it } from 'vitest';
import {
  computeNetworkDelta,
  formatBytes,
  formatLastScanNetwork,
  takeNetworkSnapshot,
  type ResourceEntryLike,
} from '../src/core/network';

describe('Zero-Trust Resource Timing network counter', () => {
  it('reports 0 requests (0 B) when no new entries are recorded during a scan', () => {
    const initialEntries: ResourceEntryLike[] = [
      { name: 'https://yamatro.github.io/veilcheck/models/l2a_model.onnx', transferSize: 1146 },
      { name: 'https://yamatro.github.io/veilcheck/tesseract/eng.traineddata.gz', transferSize: 1984000 },
    ];
    const snap = takeNetworkSnapshot(initialEntries);
    const delta = computeNetworkDelta(snap, initialEntries);

    expect(delta.requests).toBe(0);
    expect(delta.bytes).toBe(0);
    expect(delta.urls).toEqual([]);
    expect(formatLastScanNetwork(delta)).toBe('Last scan network requests: 0 (0 B)');
  });

  it('ignores in-memory blob: and data: URLs while counting real HTTP/HTTPS requests', () => {
    const beforeEntries: ResourceEntryLike[] = [
      { name: 'https://yamatro.github.io/veilcheck/assets/index.js', transferSize: 42000 },
    ];
    const snap = takeNetworkSnapshot(beforeEntries);

    const afterLocalOnly: ResourceEntryLike[] = [
      ...beforeEntries,
      { name: 'blob:https://yamatro.github.io/abc-123', transferSize: 0 },
      { name: 'data:image/png;base64,iVBORw0KGgo=', transferSize: 0 },
    ];
    const localDelta = computeNetworkDelta(snap, afterLocalOnly);
    expect(localDelta.requests).toBe(0);
    expect(localDelta.bytes).toBe(0);

    const afterExternalCall: ResourceEntryLike[] = [
      ...afterLocalOnly,
      { name: 'https://api.example.invalid/leak', transferSize: 1536 },
      { name: 'https://cdn.example.invalid/extra.bin', encodedBodySize: 512 },
    ];
    const leakDelta = computeNetworkDelta(snap, afterExternalCall);
    expect(leakDelta.requests).toBe(2);
    expect(leakDelta.bytes).toBe(2048);
    expect(leakDelta.urls).toEqual([
      'https://api.example.invalid/leak',
      'https://cdn.example.invalid/extra.bin',
    ]);
    expect(formatLastScanNetwork(leakDelta)).toBe('Last scan network requests: 2 (2.0 KB)');
  });

  it('formats byte sizes cleanly across B, KB, and MB ranges', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(-5)).toBe('0 B');
    expect(formatBytes(420)).toBe('420 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(2.5 * 1024 * 1024)).toBe('2.50 MB');
    expect(formatLastScanNetwork(null)).toBe('Scan network requests: waiting for a completed scan');
  });
});
