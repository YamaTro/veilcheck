import { useEffect, useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import { formatLastScanNetwork, type NetworkDelta } from '../core/network';
import { PRESETS, type PresetSample } from '../data/presets';
import { VeilCheckEngine, type EngineReadiness, type FullScanOutput } from '../ml/engine';
import { AttackChainDiagram } from './components/AttackChainDiagram';
import { BenchmarkSection } from './components/BenchmarkSection';
import { EvidencePanel } from './components/EvidencePanel';
import { FamilyWarningCard } from './components/FamilyWarningCard';
import { RiskGauge } from './components/RiskGauge';
import { StressTestPanel } from './components/StressTestPanel';
import { TacticsPanel } from './components/TacticsPanel';

interface LastScanInput {
  readonly text: string;
  readonly imageBlob: Blob | null;
  readonly presetId: string | null;
}

type ToolTabId = 'warning' | 'stress' | 'benchmark';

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

  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ToolTabId>('benchmark');

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanOutput, setScanOutput] = useState<FullScanOutput | null>(null);
  const [lastNetworkDelta, setLastNetworkDelta] = useState<NetworkDelta | null>(null);

  const lastInputRef = useRef<LastScanInput | null>(null);
  const scanInProgressRef = useRef(false);
  const toolsRef = useRef<HTMLElement | null>(null);
  const resultsTopRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const engine = engineRef.current!;
    const presetImages = PRESETS.map((p) => p.imageAsset).filter(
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

  // Retain a pending refresh if MiniLM becomes ready while the first scan is running.
  useEffect(() => {
    const pending = lastInputRef.current;
    if (
      readiness.worker.l2bState === 'ready' &&
      !scanning &&
      pending &&
      scanOutput?.analysis?.l2bLoaded === false
    ) {
      void runScan(pending.text, pending.imageBlob, pending.presetId);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [readiness.worker.l2bState, scanning, scanOutput]);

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

  async function runScan(
    text: string,
    imageBlob: Blob | null,
    presetId: string | null = null,
    presetImage?: PresetSample,
  ) {
    if (scanInProgressRef.current) return;
    const engine = engineRef.current!;
    const refreshWhenReady = engine.getReadiness().worker.l2bState !== 'ready';
    scanInProgressRef.current = true;
    setScanning(true);
    setScanError(null);
    setScanOutput(null);
    setLastNetworkDelta(null);
    setActivePresetId(presetId);
    lastInputRef.current = null;

    try {
      if (presetImage?.imageAsset) {
        imageBlob = await engine.getPresetImageBlob(presetImage.imageAsset);
        attachImageBlob(imageBlob, `${presetImage.title} (${presetImage.imageAsset})`);
      }
      if (!imageBlob && text.trim().length === 0) {
        throw new Error('Enter a message or upload an image to analyze.');
      }
      const output = imageBlob
        ? await engine.analyzeImage(imageBlob, text)
        : await engine.analyzeText(text);
      if (refreshWhenReady && output.analysis?.l2bLoaded === false) {
        lastInputRef.current = { text, imageBlob, presetId };
      }
      setScanOutput(output);
      setLastNetworkDelta(output.networkDelta);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Analysis failed.');
    } finally {
      scanInProgressRef.current = false;
      setScanning(false);
    }
  }

  async function handlePresetClick(preset: PresetSample) {
    if (scanInProgressRef.current) return;
    clearImage();
    if (preset.kind === 'image' && preset.imageAsset) {
      setTextInput('');
      await runScan('', null, preset.id, preset);
      return;
    }

    setTextInput(preset.text);
    await runScan(preset.text, null, preset.id);
  }

  function handleInspectStressVariant(obfuscatedText: string) {
    if (scanInProgressRef.current) return;
    clearImage();
    setTextInput(obfuscatedText);
    void runScan(obfuscatedText, null, null);
    resultsTopRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function jumpToToolTab(tab: ToolTabId) {
    setActiveTab(tab);
    toolsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) {
      lastInputRef.current = null;
      setActivePresetId(null);
      attachImageBlob(file, file.name);
    }
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setIsDragging(false);
    if (scanInProgressRef.current) return;
    const file = e.dataTransfer.files?.[0];
    if (file && file.type.startsWith('image/')) {
      lastInputRef.current = null;
      setActivePresetId(null);
      attachImageBlob(file, file.name);
    }
  }

  const analysis = scanOutput?.analysis ?? null;
  const scoring = analysis?.scoring ?? null;
  const features = analysis?.features ?? null;
  const activePreset = activePresetId
    ? PRESETS.find((p) => p.id === activePresetId) ?? null
    : null;

  // Source text for Adversarial Stress Test: prefer analyzed combined text (includes OCR/QR), fallback to textarea
  const stressSourceText = features?.debug.combinedText || textInput;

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

  const networkPillClass = lastNetworkDelta
    ? lastNetworkDelta.requests === 0 ? 'net-zero' : 'warn'
    : '';

  return (
    <div className="vc-shell">
      <header className="vc-header">
        <div className="vc-brand">
          <div className="vc-brand-title-row">
            <span className="vc-logo-mark" aria-hidden="true">
              <svg viewBox="0 0 32 32" width="28" height="28">
                <rect width="32" height="32" rx="8" fill="#132233" />
                <path
                  d="M16 4.5l9.5 3.8v6.8c0 6.1-4.1 11-9.5 12.4-5.4-1.4-9.5-6.3-9.5-12.4V8.3L16 4.5z"
                  fill="none"
                  stroke="#38b2f6"
                  strokeWidth="2.2"
                />
                <path
                  d="M11.8 16.2l3 3 5.8-6.1"
                  fill="none"
                  stroke="#2dd4a0"
                  strokeWidth="2.4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </span>
            <h1>VeilCheck</h1>
          </div>
          <p>
            100% browser-native multimodal scam forensic engine — zero cloud calls, zero bytes sent.
          </p>
        </div>

        <div className="vc-status-strip" aria-label="Local engine status">
          <span className={`vc-pill ${l2aPillClass}`}>
            {readiness.worker.l2aState === 'ready'
              ? `L1+L2A ${readiness.worker.l2aMode === 'onnx' ? 'ONNX' : 'Pure-TS'}`
              : readiness.worker.l2aState === 'error'
                ? 'L2A Error'
                : 'L1+L2A Loading...'}
          </span>

          <span className={`vc-pill ${l2bPillClass}`}>
            {readiness.worker.l2bState === 'ready'
              ? `MiniLM Ready (${readiness.worker.l2bLoadMs} ms)`
              : readiness.worker.l2bState === 'fallback'
                ? 'Fast Forensic Fallback'
                : 'MiniLM Loading...'}
          </span>

          <span className={`vc-pill ${ocrPillClass}`}>
            {readiness.ocrState === 'ready'
              ? `OCR Ready (eng)`
              : readiness.ocrState === 'error'
                ? 'OCR Unavailable'
                : 'OCR Preloading...'}
          </span>

          {readiness.offlineReady && (
            <span className="vc-pill ok">Offline Ready</span>
          )}

          <span
            className={`vc-pill ${networkPillClass}`}
            data-testid="network-counter"
          >
            {formatLastScanNetwork(lastNetworkDelta)}
          </span>
        </div>
      </header>

      {/* Curated 8 Presets Strip */}
      <section className="vc-presets-section" aria-label="Curated forensic presets">
        <div className="vc-presets-head">
          <div>
            <h2>Sample Scenarios (8 Synthetic Presets)</h2>
            <p>
              Click any scenario to run a live local scan — synthetic domains (.example / .invalid), RFC 5737 test IPs, and 555 numbers only.
            </p>
          </div>
          <span className="vc-presets-hint">1-click local analysis</span>
        </div>

        <div className="vc-presets-grid">
          {PRESETS.map((preset) => {
            const isSelected = activePresetId === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                className={`vc-preset-card ${preset.expectedRisk} ${isSelected ? 'selected' : ''}`}
                disabled={scanning || readiness.worker.l2aState !== 'ready'}
                onClick={() => void handlePresetClick(preset)}
                title={preset.summary}
              >
                <div className="vc-preset-top">
                  <span className="vc-preset-name">{preset.shortLabel}</span>
                  <span className={`vc-band-pill ${preset.expectedRisk}`}>
                    {preset.expectedRisk === 'high' ? 'High' : 'Low'}{' '}
                    {preset.expectedBand[0]}–{preset.expectedBand[1]}
                  </span>
                </div>
                <span className="vc-preset-cat">{preset.categoryTag}</span>
              </button>
            );
          })}
        </div>
      </section>

      {/* Primary Two-Column Forensic Workspace */}
      <main className="vc-workspace" ref={resultsTopRef}>
        {/* Left column: Input */}
        <section className="vc-panel vc-input-panel" aria-label="Message and image input">
          <div className="vc-panel-head">
            <div>
              <h2>Inspect Message or Screenshot</h2>
              <p className="vc-panel-sub">
                Paste suspicious SMS/DM text, or drop a screenshot / QR slip for local OCR &amp; QR decoding
              </p>
            </div>
          </div>

          <textarea
            className="vc-textarea"
            placeholder="Paste a suspicious SMS, recruitment DM, courier notice, or URL here..."
            value={textInput}
            disabled={scanning}
            onChange={(e) => {
              lastInputRef.current = null;
              setActivePresetId(null);
              setTextInput(e.target.value);
            }}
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
              <div className="vc-file-copy">
                <strong>Screenshot / QR Image (Local jsQR + English OCR)</strong>
                <span>{selectedFileName || 'Drop PNG/JPEG here or choose a local file'}</span>
              </div>
              <label className="vc-file-picker">
                <span>Choose Image</span>
                <input
                  type="file"
                  accept="image/*"
                  disabled={scanning}
                  onChange={handleFileChange}
                  aria-label="Upload screenshot or QR image"
                />
              </label>
            </div>

            {previewUrl && (
              <div className="vc-preview-wrap">
                <img
                  src={previewUrl}
                  alt="Uploaded preview"
                  className="vc-preview-img"
                />
                <button
                  type="button"
                  className="vc-btn-ghost"
                  disabled={scanning}
                  onClick={() => {
                    lastInputRef.current = null;
                    clearImage();
                  }}
                >
                  Remove Image
                </button>
              </div>
            )}
          </div>

          <div className="vc-actions">
            <button
              type="button"
              className="vc-btn-primary"
              disabled={scanning || readiness.worker.l2aState !== 'ready'}
              onClick={() => void runScan(textInput, selectedFile, activePresetId)}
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
                setLastNetworkDelta(null);
                setActivePresetId(null);
                lastInputRef.current = null;
              }}
            >
              Clear
            </button>
          </div>

          {readiness.worker.l2bState === 'loading' && (
            <div className="vc-banner">
              Loading local tactic model (<code>all-MiniLM-L6-v2</code>)... Fast Forensic mode (L1+L2A) is ready now and will automatically refresh scores once MiniLM finishes loading.
            </div>
          )}

          {readiness.worker.l2bState === 'fallback' && (
            <div className="vc-banner warn">
              Running in Fast Forensic mode (L1+L2A, <code>logit_L2B = 0</code>).{' '}
              {readiness.worker.l2bError ?? ''}
            </div>
          )}

          {scanError && <div className="vc-banner err" role="alert">{scanError}</div>}
          {scanOutput?.notice && (
            <div className="vc-banner warn" role="status">{scanOutput.notice}</div>
          )}

          {scoring && (
            <div className="vc-quick-jumps">
              <button
                type="button"
                className="vc-jump-btn"
                onClick={() => jumpToToolTab('warning')}
              >
                Open Family Warning Card
              </button>
              <button
                type="button"
                className="vc-jump-btn"
                onClick={() => jumpToToolTab('stress')}
              >
                Run 6-Attack Stress Test
              </button>
            </div>
          )}
        </section>

        {/* Right column: Forensic Analysis Results */}
        <div className="vc-results-col">
          {!scoring || !features || !analysis ? (
            <section className="vc-panel vc-empty-panel">
              <h2>Ready for Zero-Trust Inspection</h2>
              <p>
                Choose any of the 8 synthetic presets above, or paste a suspicious message / drop a QR screenshot on the left. Every forensic check — Unicode X-Ray, URL brand impersonation, ONNX structural scoring, MiniLM psychological tactics, jsQR, and English OCR — executes locally inside your browser.
              </p>
              <div className="vc-empty-layers">
                <div className="vc-layer-chip">
                  <strong>Layer 1</strong>
                  <span>Unicode X-Ray, URL Forensics, QR &amp; OCR</span>
                </div>
                <div className="vc-layer-chip">
                  <strong>Layer 2</strong>
                  <span>Calibrated ONNX Model + MiniLM 5-Tactic Vectors</span>
                </div>
                <div className="vc-layer-chip">
                  <strong>Layer 3</strong>
                  <span>4-Stage Attack Chain &amp; Bootstrap Uncertainty</span>
                </div>
              </div>
            </section>
          ) : (
            <>
              <RiskGauge
                scoring={scoring}
                l2aMode={analysis.l2aMode}
                l2bLoaded={analysis.l2bLoaded}
                timings={analysis.timings}
                activePreset={activePreset}
              />

              <AttackChainDiagram chain={scoring.chain} />

              <TacticsPanel
                tactics={analysis.tactics}
                l2bPenalty={scoring.uncertainty.l2bPenalty}
              />

              <EvidencePanel
                features={features}
                imageOutcome={scanOutput?.imageOutcome ?? null}
              />
            </>
          )}
        </div>
      </main>

      {/* Secondary Layer 4 Tools Deck: Warning Card, Adversarial Stress Test, Benchmarks */}
      <section className="vc-tools-deck" ref={toolsRef} aria-label="Layer 4 forensic tools">
        <div className="vc-tabs" role="tablist" aria-label="Forensic tools navigation">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'warning'}
            className={`vc-tab-btn ${activeTab === 'warning' ? 'active' : ''}`}
            onClick={() => setActiveTab('warning')}
          >
            Family Warning Card
            {scoring && <span className="vc-tab-dot" />}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'stress'}
            className={`vc-tab-btn ${activeTab === 'stress' ? 'active' : ''}`}
            onClick={() => setActiveTab('stress')}
          >
            Adversarial Stress Test (6 Attacks)
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'benchmark'}
            className={`vc-tab-btn ${activeTab === 'benchmark' ? 'active' : ''}`}
            onClick={() => setActiveTab('benchmark')}
          >
            Benchmarks &amp; Offline Proof
          </button>
        </div>

        <div className="vc-tab-body" role="tabpanel">
          {activeTab === 'warning' &&
            (scoring && features ? (
              <FamilyWarningCard
                scoring={scoring}
                features={features}
                qrPayload={scanOutput?.imageOutcome?.qrPayload}
              />
            ) : (
              <section className="vc-panel vc-empty-panel">
                <h2>Family Warning Card</h2>
                <p>
                  Run an analysis on any preset or custom message first to generate a plain-language, jargon-free safety card you can copy or download as a local PNG for family members.
                </p>
              </section>
            ))}

          {activeTab === 'stress' && (
            <StressTestPanel
              engine={engineRef.current!}
              sourceText={stressSourceText}
              baselineScoring={scoring}
              disabled={scanning || readiness.worker.l2aState !== 'ready'}
              onInspectVariant={handleInspectStressVariant}
            />
          )}

          {activeTab === 'benchmark' && <BenchmarkSection />}
        </div>
      </section>

      <footer className="vc-footer">
        <span>VeilCheck — Zero-Trust Browser-Native Scam Forensics</span>
        <span>All models, OCR dictionaries, and warning cards run locally on your device.</span>
      </footer>
    </div>
  );
}
