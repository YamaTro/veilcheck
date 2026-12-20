import { useEffect, useMemo, useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import { formatLastScanNetwork, type NetworkDelta } from '../core/network';
import type { HighlightSpan } from '../core/types';
import { WALKING_SKELETON_PRESETS, type PresetSample } from '../data/presets';
import { VeilCheckEngine, type EngineReadiness, type FullScanOutput } from '../ml/engine';
import { TACTIC_DIMENSIONS } from '../ml/tactics';

interface LastScanInput {
  readonly kind: 'text' | 'image';
  readonly text: string;
  readonly imageBlob: Blob | null;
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

interface TextSegment {
  readonly text: string;
  readonly span: HighlightSpan | null;
}

function buildHighlightSegments(
  sourceText: string,
  spans: readonly HighlightSpan[],
): TextSegment[] {
  if (!sourceText) return [];
  if (spans.length === 0) return [{ text: sourceText, span: null }];

  // Keep non-overlapping spans in display order (preferring earlier/longer spans)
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

export function App() {
  const engineRef = useRef<VeilCheckEngine | null>(null);
  if (!engineRef.current) {
    engineRef.current = new VeilCheckEngine();
  }

  const [readiness, setReadiness] = useState<EngineReadiness>(() =>
    engineRef.current!.getReadiness(),
  );
  const [textInput, setTextInput] = useState<string>('');
  const [selectedFile, setSelectedFile] = useState<Blob | null>(null);
  const [selectedFileName, setSelectedFileName] = useState<string>('');
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanOutput, setScanOutput] = useState<FullScanOutput | null>(null);
  const [lastNetworkDelta, setLastNetworkDelta] = useState<NetworkDelta | null>(null);

  const lastInputRef = useRef<LastScanInput | null>(null);
  const prevL2BStateRef = useRef<string>('idle');

  useEffect(() => {
    const engine = engineRef.current!;
    const presetImages = WALKING_SKELETON_PRESETS.map((p) => p.imageAsset).filter(
      (a): a is string => Boolean(a),
    );
    const unsubscribe = engine.subscribe((next) => {
      setReadiness(next);
    });
    engine.start(presetImages);
    return () => {
      unsubscribe();
    };
  }, []);

  // Auto re-evaluate currently displayed scan once Layer 2B MiniLM finishes loading (REVIEW-04 §1.2)
  useEffect(() => {
    const prev = prevL2BStateRef.current;
    const curr = readiness.worker.l2bState;
    prevL2BStateRef.current = curr;

    if (prev !== 'ready' && curr === 'ready' && lastInputRef.current && !scanning) {
      const pending = lastInputRef.current;
      void runScan(pending.text, pending.imageBlob);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [readiness.worker.l2bState]);

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  function attachImageBlob(blob: Blob, label: string) {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setSelectedFile(blob);
    setSelectedFileName(label);
    setPreviewUrl(URL.createObjectURL(blob));
  }

  function clearImage() {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setSelectedFile(null);
    setSelectedFileName('');
    setPreviewUrl(null);
  }

  async function runScan(text: string, imageBlob: Blob | null) {
    const engine = engineRef.current!;
    const trimmed = text.trim();
    if (!imageBlob && trimmed.length === 0) {
      setScanError('Enter a message or upload an image to analyze.');
      return;
    }

    setScanning(true);
    setScanError(null);
    lastInputRef.current = {
      kind: imageBlob ? 'image' : 'text',
      text,
      imageBlob,
    };

    try {
      const output = imageBlob
        ? await engine.analyzeImage(imageBlob, text)
        : await engine.analyzeText(text);
      setScanOutput(output);
      setLastNetworkDelta(output.networkDelta);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Analysis failed.');
    } finally {
      setScanning(false);
    }
  }

  async function handlePresetClick(preset: PresetSample) {
    setScanError(null);
    if (preset.kind === 'image' && preset.imageAsset) {
      try {
        setTextInput('');
        const blob = await engineRef.current!.getPresetImageBlob(preset.imageAsset);
        attachImageBlob(blob, `${preset.title} (${preset.imageAsset})`);
        await runScan('', blob);
      } catch (err) {
        setScanError(
          err instanceof Error ? err.message : 'Failed to load preset image.',
        );
      }
      return;
    }

    clearImage();
    setTextInput(preset.text);
    await runScan(preset.text, null);
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (file) {
      attachImageBlob(file, file.name);
    }
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file && file.type.startsWith('image/')) {
      attachImageBlob(file, file.name);
    }
  }

  const analysis = scanOutput?.analysis ?? null;
  const scoring = analysis?.scoring ?? null;
  const features = analysis?.features ?? null;

  const xraySegments = useMemo(() => {
    if (!features) return [];
    return buildHighlightSegments(features.debug.combinedText, features.spans);
  }, [features]);

  const l2aPillClass =
    readiness.worker.l2aState === 'ready'
      ? 'ok'
      : readiness.worker.l2aState === 'error'
        ? 'err'
        : 'warn';

  const l2bPillClass =
    readiness.worker.l2bState === 'ready'
      ? 'ok'
      : readiness.worker.l2bState === 'fallback'
        ? 'warn'
        : '';

  const ocrPillClass =
    readiness.ocrState === 'ready'
      ? 'ok'
      : readiness.ocrState === 'error'
        ? 'err'
        : 'warn';

  const netZero = !lastNetworkDelta || lastNetworkDelta.requests === 0;

  return (
    <div className="vc-shell">
      <header className="vc-header">
        <div className="vc-brand">
          <h1>VeilCheck</h1>
          <p>
            100% browser-native multimodal scam forensic engine — zero cloud calls, zero bytes sent.
          </p>
        </div>

        <div className="vc-status-strip">
          <span className={`vc-pill ${l2aPillClass}`}>
            {readiness.worker.l2aState === 'ready'
              ? `L1+L2A Ready (${readiness.worker.l2aMode === 'onnx' ? 'ONNX WASM' : 'Pure-TS R3'})`
              : readiness.worker.l2aState === 'error'
                ? 'L2A Error'
                : 'L1+L2A Loading...'}
          </span>

          <span className={`vc-pill ${l2bPillClass}`}>
            {readiness.worker.l2bState === 'ready'
              ? `L2B MiniLM Ready (${readiness.worker.l2bLoadMs} ms)`
              : readiness.worker.l2bState === 'fallback'
                ? 'L2B Fast Forensic Fallback'
                : 'L2B MiniLM Loading...'}
          </span>

          <span className={`vc-pill ${ocrPillClass}`}>
            {readiness.ocrState === 'ready'
              ? `OCR Preloaded (eng, ${readiness.ocrLoadMs} ms)`
              : readiness.ocrState === 'error'
                ? 'OCR Unavailable'
                : 'OCR Preloading (eng)...'}
          </span>

          {readiness.offlineReady && (
            <span className="vc-pill ok">Offline Ready</span>
          )}

          <span
            className={`vc-pill ${netZero ? 'net-zero' : 'warn'}`}
            data-testid="network-counter"
          >
            {formatLastScanNetwork(lastNetworkDelta)}
          </span>
        </div>
      </header>

      <section className="vc-presets" aria-label="Sample presets">
        <span className="vc-presets-label">Try Preset:</span>
        {WALKING_SKELETON_PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            className={`vc-preset-btn ${preset.expectedRisk === 'low' ? 'benign' : 'malicious'}`}
            disabled={scanning || readiness.worker.l2aState !== 'ready'}
            onClick={() => void handlePresetClick(preset)}
            title={preset.summary}
          >
            {preset.shortLabel}
          </button>
        ))}
      </section>

      <div className="vc-grid">
        {/* Left column: Input */}
        <section className="vc-card" aria-label="Message and image input">
          <h2>1. Input Message or Screenshot / QR</h2>
          <textarea
            className="vc-textarea"
            placeholder="Paste a suspicious SMS, DM, recruitment message, or URL here..."
            value={textInput}
            onChange={(e) => setTextInput(e.target.value)}
            aria-label="Suspicious message text"
          />

          <div
            className={`vc-dropzone ${isDragging ? 'dragging' : ''}`}
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
          >
            <div className="vc-file-row">
              <span>
                <strong>Image Upload (QR + English OCR):</strong>{' '}
                {selectedFileName || 'Drop PNG/JPEG here or pick a file'}
              </span>
              <input
                type="file"
                accept="image/*"
                onChange={handleFileChange}
                aria-label="Upload screenshot or QR image"
              />
            </div>

            {previewUrl && (
              <>
                <img
                  src={previewUrl}
                  alt="Uploaded preview"
                  className="vc-preview-img"
                />
                <div>
                  <button
                    type="button"
                    className="vc-btn-secondary"
                    onClick={clearImage}
                  >
                    Remove Image
                  </button>
                </div>
              </>
            )}
          </div>

          <div className="vc-actions">
            <button
              type="button"
              className="vc-btn-primary"
              disabled={scanning || readiness.worker.l2aState !== 'ready'}
              onClick={() => void runScan(textInput, selectedFile)}
            >
              {scanning
                ? 'Analyzing locally...'
                : selectedFile
                  ? 'Analyze Image & Text'
                  : 'Analyze Message'}
            </button>
            <button
              type="button"
              className="vc-btn-secondary"
              disabled={scanning}
              onClick={() => {
                setTextInput('');
                clearImage();
                setScanOutput(null);
                setScanError(null);
                lastInputRef.current = null;
              }}
            >
              Clear
            </button>
          </div>

          {readiness.worker.l2bState === 'loading' && (
            <div className="vc-banner">
              Tactic model loading (all-MiniLM-L6-v2)... Fast Forensic mode (L1+L2A) is already active and will auto-update results once MiniLM is ready.
            </div>
          )}

          {readiness.worker.l2bState === 'fallback' && (
            <div className="vc-banner warn">
              Running in Fast Forensic mode (L1+L2A, logit_L2B = 0).{' '}
              {readiness.worker.l2bError ?? ''}
            </div>
          )}

          {scanError && <div className="vc-banner err">{scanError}</div>}
          {scanOutput?.notice && (
            <div className="vc-banner warn">{scanOutput.notice}</div>
          )}
        </section>

        {/* Right column: Forensic Analysis Results */}
        <div>
          {!scoring || !features || !analysis ? (
            <section className="vc-card">
              <div className="vc-empty">
                Select a preset above or paste a message / upload a QR screenshot and click{' '}
                <strong>Analyze Message</strong>. All ML inference, QR decoding, and English OCR run 100% locally in your browser.
              </div>
            </section>
          ) : (
            <>
              {/* Score & Uncertainty */}
              <section className="vc-card" aria-label="Risk assessment">
                <h2>2. Risk Assessment & Uncertainty</h2>
                <div className={`vc-score-hero ${scoring.riskLevel}`}>
                  <div>
                    <div>
                      <span className="vc-score-num">{scoring.score.toFixed(1)}</span>
                      <span className="vc-score-unc">
                        ± {scoring.uncertainty.halfWidth.toFixed(1)}
                      </span>
                    </div>
                    <div className="vc-score-band">
                      95% Bootstrap Range: {scoring.uncertainty.lowerBound.toFixed(1)} –{' '}
                      {scoring.uncertainty.upperBound.toFixed(1)} / 100 (Thresholds: High ≥{' '}
                      {scoring.thresholds.high}, Caution ≥ {scoring.thresholds.caution})
                    </div>
                  </div>
                  <span className={`vc-risk-badge ${scoring.riskLevel}`}>
                    {scoring.riskLevel === 'high'
                      ? 'HIGH RISK'
                      : scoring.riskLevel === 'caution'
                        ? 'CAUTION'
                        : 'LOW RISK'}
                  </span>
                </div>

                <div className="vc-meta-row">
                  <span>
                    L2A: {analysis.l2aMode === 'onnx' ? 'ONNX Runtime Web' : 'Pure-TS Fallback (R3)'}
                  </span>
                  <span>
                    L2B: {analysis.l2bLoaded ? 'MiniLM Active' : 'Unloaded (logit_L2B=0)'}
                  </span>
                  <span>
                    Logits: prior={scoring.breakdown.logitPrior.toFixed(2)} | L2A=
                    {scoring.breakdown.logitL2A.toFixed(2)} | L2B=
                    {scoring.breakdown.logitL2B.toFixed(2)} | chain=
                    {scoring.breakdown.logitChain.toFixed(2)}
                  </span>
                  <span>
                    Timings: L1 {analysis.timings.l1Ms}ms · L2A {analysis.timings.l2aMs}ms · L2B{' '}
                    {analysis.timings.l2bMs}ms · Total {analysis.timings.totalMs}ms
                  </span>
                </div>
              </section>

              {/* Attack Chain */}
              <section className="vc-card" aria-label="Attack chain stages">
                <h2>
                  3. Attack Chain Progression ({scoring.chain.activeCount}/4 Active Stages)
                </h2>
                <div className="vc-chain-grid">
                  {scoring.chain.stages.map((stage) => (
                    <div
                      key={stage.id}
                      className={`vc-stage ${stage.active ? 'active' : ''}`}
                    >
                      <div className="vc-stage-head">
                        <span>{stage.label}</span>
                        <span className="vc-stage-conf">
                          {Math.round(stage.confidence * 100)}%
                        </span>
                      </div>
                      {stage.triggers.length > 0 ? (
                        <ul className="vc-stage-triggers">
                          {stage.triggers.slice(0, 3).map((tr, i) => (
                            <li key={i}>{tr}</li>
                          ))}
                        </ul>
                      ) : (
                        <div className="vc-stage-triggers" style={{ paddingLeft: 0 }}>
                          No triggers fired
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </section>

              {/* Layer 2B 5-Dimension Psychological Tactic Vector */}
              <section className="vc-card" aria-label="Psychological manipulation tactics">
                <h2>4. Psychological Manipulation Tactics (Layer 2B MiniLM)</h2>
                {analysis.tactics ? (
                  <div className="vc-tactic-list">
                    {TACTIC_DIMENSIONS.map((dim) => {
                      const val = analysis.tactics![dim.key];
                      const pct = Math.round(val * 100);
                      return (
                        <div key={dim.key} className="vc-tactic-row" title={dim.description}>
                          <span>{dim.label}</span>
                          <div className="vc-bar-track">
                            <div
                              className="vc-bar-fill"
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <span style={{ textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>
                            {pct}%
                          </span>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="vc-stage-conf">
                    Layer 2B MiniLM not active for this scan (using deterministic L1 + structural L2A with logit_L2B = 0 and +{scoring.uncertainty.l2bPenalty.toFixed(1)} epistemic uncertainty margin).
                  </div>
                )}
              </section>

              {/* Evidence Highlights & Image Extraction */}
              <section className="vc-card" aria-label="Forensic evidence highlights">
                <h2>5. Forensic Evidence Highlights ({features.spans.length} cues)</h2>

                {scanOutput?.imageOutcome && (
                  <div className="vc-kv">
                    <div>
                      <strong>QR Payload:</strong>{' '}
                      {scanOutput.imageOutcome.qrPayload ?? 'None detected'}{' '}
                      ({scanOutput.imageOutcome.qrMs} ms)
                    </div>
                    <div>
                      <strong>OCR Extracted Text (eng, conf {Math.round(scanOutput.imageOutcome.ocr.confidence)}%):</strong>{' '}
                      {scanOutput.imageOutcome.ocr.text || 'None detected'}{' '}
                      ({scanOutput.imageOutcome.ocrMs} ms)
                    </div>
                  </div>
                )}

                {features.debug.combinedText && (
                  <div className="vc-xray-box">
                    {xraySegments.map((seg, idx) =>
                      seg.span ? (
                        <mark
                          key={idx}
                          className={`vc-hl ${classifyHighlight(seg.span)}`}
                          title={`${seg.span.category}: ${seg.span.reason}`}
                        >
                          {seg.text}
                        </mark>
                      ) : (
                        <span key={idx}>{seg.text}</span>
                      ),
                    )}
                  </div>
                )}

                {features.spans.length > 0 ? (
                  <ul className="vc-evidence-list">
                    {features.spans.slice(0, 14).map((span, idx) => (
                      <li key={idx} className="vc-evidence-item">
                        <span className="vc-tag">{span.category}</span>
                        <code>{span.text}</code>
                        <span style={{ color: 'var(--text-muted)' }}>
                          {span.reason}
                          {span.suppressed ? ' (suppressed in defensive context)' : ''}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div className="vc-stage-conf" style={{ marginTop: '0.5rem' }}>
                    No malicious keywords, Unicode anomalies, or suspicious URLs detected.
                  </div>
                )}
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
