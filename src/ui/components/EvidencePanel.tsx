import { useMemo, useState } from 'react';
import type { ImageScanOutcome } from '../../core/ocr';
import type { FeatureExtractionResult, HighlightSpan } from '../../core/types';

interface EvidencePanelProps {
  readonly features: FeatureExtractionResult;
  readonly imageOutcome: ImageScanOutcome | null;
}

interface TextSegment {
  readonly text: string;
  readonly span: HighlightSpan | null;
}

function classifyHighlight(span: HighlightSpan): string {
  if (span.suppressed) return 'suppressed';
  if (
    span.category === 'homoglyph' ||
    span.category === 'zero_width' ||
    span.category === 'bidi_control' ||
    span.category === 'obfuscation'
  ) {
    return 'anomaly';
  }
  if (span.category === 'url_suspicious') {
    return 'url';
  }
  return 'signal';
}

function formatVisibleSpanText(text: string, span: HighlightSpan): string {
  if (span.category === 'zero_width') {
    return '[ZWSP]';
  }
  if (span.category === 'bidi_control') {
    return '[BIDI]';
  }
  return text;
}

const CATEGORY_LABELS: Readonly<Record<string, string>> = {
  homoglyph: 'Homoglyph',
  zero_width: 'Zero-Width',
  bidi_control: 'Bidi Control',
  obfuscation: 'Obfuscation',
  url_suspicious: 'Suspicious URL',
  urgency: 'Urgency',
  excessive_reward: 'Reward Lure',
  external_app: 'Off-Platform',
  personal_info: 'Info Harvest',
  contact_pattern: 'Contact Pattern',
};

function buildHighlightSegments(
  sourceText: string,
  spans: readonly HighlightSpan[],
): TextSegment[] {
  if (!sourceText) return [];
  if (spans.length === 0) return [{ text: sourceText, span: null }];

  const valid = spans
    .filter((s) => s.start >= 0 && s.end > s.start && s.end <= sourceText.length)
    .sort((a, b) => a.start - b.start || b.end - a.end);

  const merged: HighlightSpan[] = [];
  let cursor = 0;
  for (const s of valid) {
    if (s.start >= cursor) {
      merged.push(s);
      cursor = s.end;
    }
  }

  const out: TextSegment[] = [];
  let pos = 0;
  for (const s of merged) {
    if (s.start > pos) {
      out.push({ text: sourceText.slice(pos, s.start), span: null });
    }
    out.push({ text: sourceText.slice(s.start, s.end), span: s });
    pos = s.end;
  }
  if (pos < sourceText.length) {
    out.push({ text: sourceText.slice(pos), span: null });
  }
  return out;
}

export function EvidencePanel({ features, imageOutcome }: EvidencePanelProps) {
  const [showAllCues, setShowAllCues] = useState(false);

  const segments = useMemo(
    () => buildHighlightSegments(features.debug.combinedText, features.spans),
    [features],
  );

  const norm = features.debug.normalization;
  const evasionTotal =
    norm.homoglyphCount +
    norm.zeroWidthCount +
    norm.bidiControlCount +
    norm.obfuscationCount;

  const visibleSpans = showAllCues ? features.spans : features.spans.slice(0, 12);

  return (
    <section className="vc-panel" aria-label="Forensic evidence highlights">
      <div className="vc-panel-head">
        <div>
          <h2>Forensic X-Ray & Evidence</h2>
          <p className="vc-panel-sub">
            {features.spans.length} cue(s) highlighted · {evasionTotal} Unicode/obfuscation anomaly count
          </p>
        </div>
        <div className="vc-legend" aria-label="Highlight color key">
          <span className="vc-legend-item anomaly">Evasion</span>
          <span className="vc-legend-item url">URL Risk</span>
          <span className="vc-legend-item signal">Signal</span>
          <span className="vc-legend-item suppressed">Suppressed</span>
        </div>
      </div>

      {imageOutcome && (
        <div className="vc-image-forensics">
          <div className="vc-kv-row">
            <span className="vc-kv-key">QR Decoded ({imageOutcome.qrMs} ms)</span>
            <code className="vc-kv-val">
              {imageOutcome.qrPayload ?? 'None detected'}
            </code>
          </div>
          <div className="vc-kv-row">
            <span className="vc-kv-key">
              English OCR ({Math.round(imageOutcome.ocr.confidence)}% conf · {imageOutcome.ocrMs} ms)
            </span>
            <span className="vc-kv-val">
              {imageOutcome.ocr.text || 'No readable text extracted'}
            </span>
          </div>
        </div>
      )}

      {features.debug.combinedText && (
        <div className="vc-xray-box" aria-label="Highlighted message text">
          {segments.map((seg, idx) =>
            seg.span ? (
              <mark
                key={idx}
                className={`vc-hl ${classifyHighlight(seg.span)}`}
                title={`${CATEGORY_LABELS[seg.span.category] ?? seg.span.category}: ${seg.span.reason}`}
              >
                {formatVisibleSpanText(seg.text, seg.span)}
              </mark>
            ) : (
              <span key={idx}>{seg.text}</span>
            ),
          )}
        </div>
      )}

      {evasionTotal > 0 && (
        <div className="vc-normalized-preview">
          <span className="vc-normalized-label">De-obfuscated text seen by Layer 1/2:</span>
          <p>{norm.deobfuscatedText}</p>
        </div>
      )}

      {features.spans.length > 0 ? (
        <>
          <ul className="vc-evidence-list">
            {visibleSpans.map((span, idx) => (
              <li key={idx} className="vc-evidence-item">
                <span className={`vc-tag ${classifyHighlight(span)}`}>
                  {CATEGORY_LABELS[span.category] ?? span.category}
                </span>
                <code className="vc-evidence-token">
                  {formatVisibleSpanText(span.text, span)}
                </code>
                <span className="vc-evidence-reason">
                  {span.reason}
                  {span.suppressed ? ' (suppressed in defensive context)' : ''}
                </span>
              </li>
            ))}
          </ul>

          {features.spans.length > 12 && (
            <button
              type="button"
              className="vc-btn-ghost"
              onClick={() => setShowAllCues((v) => !v)}
            >
              {showAllCues
                ? 'Show fewer cues'
                : `Show all ${features.spans.length} cues`}
            </button>
          )}
        </>
      ) : (
        <p className="vc-empty-inline">
          No malicious keywords, Unicode evasion anomalies, or suspicious URLs were detected in this message.
        </p>
      )}
    </section>
  );
}
