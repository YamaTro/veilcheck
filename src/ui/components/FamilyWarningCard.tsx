import { useEffect, useMemo, useRef, useState } from 'react';
import type { RiskScoringResult } from '../../core/scoring';
import type { FeatureExtractionResult } from '../../core/types';
import {
  buildFamilyWarningCard,
  formatWarningCardText,
  renderWarningCardToCanvas,
} from '../../core/warningCard';

interface FamilyWarningCardProps {
  readonly scoring: RiskScoringResult;
  readonly features: FeatureExtractionResult;
  readonly qrPayload?: string | null;
}

export function FamilyWarningCard({
  scoring,
  features,
  qrPayload,
}: FamilyWarningCardProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'error'>('idle');
  const [downloadStatus, setDownloadStatus] = useState<string | null>(null);
  const [showPlainText, setShowPlainText] = useState(false);
  const [pngAvailable, setPngAvailable] = useState(false);

  const card = useMemo(
    () => buildFamilyWarningCard({ scoring, features, qrPayload }),
    [scoring, features, qrPayload],
  );

  const plainText = useMemo(() => formatWarningCardText(card), [card]);

  useEffect(() => {
    const canvas = canvasRef.current;
    setPngAvailable(canvas ? renderWarningCardToCanvas(card, canvas) : false);
    setCopyStatus('idle');
    setDownloadStatus(null);
  }, [card]);

  async function handleCopyText() {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(plainText);
      } else {
        const ta = document.createElement('textarea');
        ta.value = plainText;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const focused = document.activeElement;
        try {
          if (!document.execCommand('copy')) throw new Error('Clipboard unavailable');
        } finally {
          ta.remove();
          if (focused instanceof HTMLElement) focused.focus();
        }
      }
      setCopyStatus('copied');
      window.setTimeout(() => setCopyStatus('idle'), 2600);
    } catch {
      setCopyStatus('error');
      setShowPlainText(true);
    }
  }

  function handleDownloadPng() {
    const canvas = canvasRef.current;
    if (!canvas) return;
    canvas.toBlob((blob) => {
      if (!blob) {
        setDownloadStatus('The PNG export failed. Download the plain-text warning instead.');
        setPngAvailable(false);
        setShowPlainText(true);
        return;
      }
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `veilcheck-family-warning-${card.riskLevel}.png`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setDownloadStatus('Saved PNG card locally (0 bytes sent)');
      window.setTimeout(() => setDownloadStatus(null), 3000);
    }, 'image/png');
  }

  function handleDownloadText() {
    const blob = new Blob([plainText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `veilcheck-family-warning-${card.riskLevel}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setDownloadStatus('Saved plain-text warning locally (0 bytes sent)');
    window.setTimeout(() => setDownloadStatus(null), 3000);
  }

  return (
    <section className="vc-panel" aria-label="Family warning card generator">
      <div className="vc-panel-head">
        <div>
          <h2>Family Warning Card</h2>
          <p className="vc-panel-sub">
            Plain-language safety card generated locally on Canvas — share via LINE, WhatsApp, or SMS without uploading private screenshots
          </p>
        </div>
        <span className="vc-mini-badge active">100% Local Canvas</span>
      </div>

      <div className="vc-card-actions">
        <button
          type="button"
          className="vc-btn-primary"
          disabled={!pngAvailable}
          onClick={handleDownloadPng}
        >
          Download PNG Card
        </button>
        <button
          type="button"
          className="vc-btn-secondary"
          onClick={() => void handleCopyText()}
        >
          {copyStatus === 'copied'
            ? 'Copied Warning Text'
            : copyStatus === 'error'
              ? 'Copy Failed — Use Text View'
              : 'Copy Warning Text'}
        </button>
        <button
          type="button"
          className="vc-btn-secondary"
          onClick={handleDownloadText}
        >
          Download .txt
        </button>
        {pngAvailable && (
          <button
            type="button"
            className="vc-btn-ghost"
            aria-expanded={showPlainText}
            aria-controls="vc-warning-plain-text"
            onClick={() => setShowPlainText((v) => !v)}
          >
            {showPlainText ? 'Hide Plain Text' : 'Show Plain Text'}
          </button>
        )}
      </div>

      {downloadStatus && (
        <div className="vc-inline-toast" role="status">
          {downloadStatus}
        </div>
      )}

      <div className="vc-canvas-frame" hidden={!pngAvailable}>
        <canvas
          ref={canvasRef}
          className="vc-warning-canvas"
          aria-label={`Family warning card preview: ${card.verdictHeadline}`}
        />
      </div>

      <pre
        id="vc-warning-plain-text"
        className="vc-warning-pre"
        aria-label="Shareable plain text warning"
        hidden={pngAvailable && !showPlainText}
      >
        {plainText}
      </pre>
    </section>
  );
}
