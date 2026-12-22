# VeilCheck

**100% browser-native multimodal scam forensic engine — zero cloud calls, zero data leaves the device.**

[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-0ea5e9?style=flat-square)](https://yamatro.github.io/veilcheck/)
[![Track](https://img.shields.io/badge/ForgeHacks%20Dec%202026-AI%20%2B%20Cybersecurity-2dd4a0?style=flat-square)](https://github.com/YamaTro/veilcheck)
[![License: MIT](https://img.shields.io/badge/License-MIT-94a3b8?style=flat-square)](./LICENSE)

- **Live Demo (GitHub Pages):** [https://yamatro.github.io/veilcheck/](https://yamatro.github.io/veilcheck/)
- **Demo Video (2:46):** [Watch the VeilCheck demo](https://youtu.be/wGMaFjTz59k)
- **Repository:** [https://github.com/YamaTro/veilcheck](https://github.com/YamaTro/veilcheck)
- **Hackathon Track:** ForgeHacks December 2026 — **AI + Cybersecurity**

VeilCheck inspects suspicious SMS messages, social media DMs (including bilingual Japanese/English *yami-baito* illegal-job recruitment), and malicious QR code notices (*Quishing*) **entirely inside your browser**. Instead of uploading private screenshots to a cloud LLM or relying on brittle keyword blocklists, VeilCheck strips obfuscation, runs dual local machine learning models inside a Web Worker, maps the **Lure → Isolation → Pressure → Harvest** attack chain with bootstrap uncertainty bands, and generates a jargon-free **Family Warning Card** PNG locally on Canvas.

---

## 1. Architecture (4-Layer Zero-Trust Client-Side Pipeline)

VeilCheck ships as a static frontend on GitHub Pages with **zero backend servers, zero API keys, and zero external inference calls**. All ML models, ONNX Runtime Web WASM binaries, and English OCR data (`42.2 MiB` / 44.3 MB total, measured over the tracked `public/` assets) are served same-origin from `public/` and executed single-threaded inside a Web Worker (no `SharedArrayBuffer` / COOP-COEP headers required). Start online and keep the page open after the assets preload. Once the structural model is ready, scans can run while MiniLM initializes.

```text
Input: Suspicious Text (EN / JA)  OR  Screenshot / QR Notice Image (PNG / JPEG)
  │
  ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 1: Deterministic Forensics (src/core/, synchronous & instant)          │
│  • Multimodal extraction: jsQR (QR payload decode) + Tesseract.js (eng OCR)  │
│  • Unicode X-Ray: Cyrillic/Greek homoglyph normalization, zero-width & Bidi  │
│    control detection ([ZWSP]/[BIDI]), leetspeak & dot-splitting unfolding    │
│  • Structural URL forensics (no external fetch): Levenshtein distance vs.    │
│    20 EN/JA brands, IP literals, Punycode, @-trick, subdomains, shorteners   │
│  • Bilingual EN/JA stylometric & intent cues + 34-feature single-source vec  │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ 34 structural features (schema 1.0.0)
                      ┌─────────────────┴─────────────────┐
                      ▼                                   ▼
┌─────────────────────────────────────────┐ ┌──────────────────────────────────┐
│ Layer 2A: Structural ML (Web Worker)    │ │ Layer 2B: Semantic Tactics       │
│  • Calibrated L2 Logistic Regression    │ │   (Web Worker, same-origin)      │
│    (l2a_model.onnx, 1.1 KB, opset 15)   │ │  • Xenova/all-MiniLM-L6-v2 (q8,  │
│  • ONNX Runtime Web WASM + pure-TS      │ │    21.91 MB, allowRemoteModels=  │
│    parity fallback (max diff ≤ 0.1 pts) │ │    false) via Transformers.js v4 │
│  • 20-model cluster-bootstrap ensemble  │ │  • Cosine similarity to 5 scam   │
│    for the score uncertainty band │ │    manipulation tactics          │
└────────────────────┬────────────────────┘ └────────────────┬─────────────────┘
                     │ logit_L2A                             │ logit_L2B (0 if unloaded)
                     └──────────────────┬────────────────────┘
                                        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 3: Attack-Chain Graph & Bayesian Log-Odds Fusion (src/core/scoring.ts) │
│  • 4 stages: Lure → Isolation → Pressure → Harvest                           │
│  • Additive log-odds: logit = logit_prior + logit_L2A + logit_L2B +          │
│    logit_chain (bounded multi-stage interaction bonus; 0 for single stage)   │
│  • Output: score = 100 · sigmoid(logit), ±δ score band, High ≥70 / Caution 40–69 │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Explainable Zero-Trust UI (src/ui/, React 19 + TypeScript + Vite)   │
│  • SVG Risk Gauge, 4-Stage Attack Chain, 5-Axis Tactics Radar, Forensic X-Ray│
│  • 8 Synthetic Presets, 6-Attack Stress Test, Holdout Benchmark Panel        │
│  • Local Canvas Family Warning Card (1080×740 PNG) + live 0 B network proof  │
└──────────────────────────────────────────────────────────────────────────────┘
```

| Layer | Module Path | Responsibility | Runtime & Asset Footprint |
|---|---|---|---|
| **Layer 1** | `src/core/{normalize,url,signals,qr,ocr,features}.ts` | Unicode de-obfuscation, URL structural checks, EN/JA signals, QR decoding, English OCR, single-source 34-dim feature vector | Synchronous TS + `jsQR` + same-origin `Tesseract.js` (`5.71 MB` `eng` WASM/data) |
| **Layer 2A** | `src/ml/{l2a,worker}.ts` | Calibrated structural classifier + 20-model bootstrap variance (`1.96σ`) | `l2a_model.onnx` (`1.1 KB`) + `l2a_bootstrap.json` (`6.3 KB`) on shared ORT WASM (`13.63 MB`) |
| **Layer 2B** | `src/ml/{tactics,worker}.ts` | 5-dimension psychological tactic embeddings (`Urgency`, `Isolation`, `Authority`, `Excessive Reward`, `Personal Info`) | Same-origin `all-MiniLM-L6-v2` q8 ONNX (`21.91 MB`) + WordPiece tokenizer (`allowRemoteModels=false`) |
| **Layer 3** | `src/core/scoring.ts` | Bayesian log-odds fusion, 4-stage attack chain state transition graph, anti-double-counting interaction boost, bootstrap uncertainty | Pure TypeScript (`< 0.2 ms` per scan) |
| **Layer 4** | `src/ui/` & `src/core/{network,warningCard,stressTest}.ts` | Explainable visual workspace, Resource Timing API `0 B` counter, 6-attack live evasion stress test, local Canvas warning card export | React 19 + Vite 6 static bundle, zero external fonts or CDNs |

---

## 2. Local Scoring and Explanations

Scans use the local structural model and display the evidence that contributed to the risk score. MiniLM adds manipulation-tactic scores once ready. The warning card is rendered locally for the user to export.

- **Zero Training-Serving Skew:** `src/core/features.ts` is the sole feature extractor for both offline dataset generation/training (via Node) and live browser inference—no duplicated Python feature logic.
- **Clean Decoupling of 2A and 2B:** Layer 2A consumes only Layer 1 structural features, while Layer 2B's 5 tactic scores join additively at Layer 3. If Layer 2B is still loading, VeilCheck still scores immediately with `logit_L2B = 0` and transparently adds a `+4.0` uncertainty margin, then auto-upgrades once MiniLM is ready.
- **No Double-Counting:** Layer 3's attack-chain bonus applies only when 2+ stages co-occur (`0` boost for single-stage triggers), limiting the effect of overlapping signals.

---

## 3. Verify Offline Scans After Preload

Start online and wait for the local models and assets to load before switching Chrome DevTools to Offline.

1. Open the live deployment at **[https://yamatro.github.io/veilcheck/](https://yamatro.github.io/veilcheck/)** or start a local production preview using [the build and preview commands](#run-tests-typecheck-and-production-build).
2. Wait until the header status strip shows **`L1+L2A ONNX`** or **`L1+L2A Pure-TS`**, plus **`MiniLM Ready`**, **`OCR Ready (eng)`**, and **`Offline Ready`**. The required models, runtimes, English OCR data, and bundled preset images are loaded from the same origin.
3. Open Browser DevTools (`F12`) → **Network** tab → change throttling from `No throttling` to **`Offline`** *(do not reload the page)*.
4. Clear the Network log, then click a preset such as **2. Yami-Baito DM**, **3. Quishing QR** (local `jsQR` + `Tesseract.js` OCR), or **4. Adversarial X-Ray**. For your own input, paste text or add a local image, then click **Analyze Message** or **Analyze Image & Text**.
5. Check the result and both browser measurements.
   - The analysis shows the risk gauge, 4-stage attack chain, 5-axis MiniLM radar, and Forensic X-Ray. Click **Open Family Warning Card** to view the locally generated card.
   - DevTools **Network** records **`0`** new requests.
   - The header badge measured via `performance.getEntriesByType('resource')` reads **`Last scan network requests: 0 (0 B)`**.

The video narrates scores recorded in an earlier Chromium build. The local Node/WASM recheck used ONNX, MiniLM WASM, and the bundled QR and OCR assets. The columns show scores out of 100.

| Video example | Preset | Recorded Chromium score | Local Node/WASM recheck | Recorded browser requests |
|---|---|---:|---:|---:|
| Yami-Baito DM (JA + EN) | 2 | 100.0 ±1.5 | 100.0 ±1.5 | 0 (0 B) |
| Quishing QR (image, QR + OCR) | 3 | 100.0 | 100.0 | 0 (0 B) |
| Adversarial X-Ray (homoglyph + ZWSP) | 4 | 99.9 | 100.0 | 0 (0 B) |
| Legit Notice (Benign), amazon.com | 5 | 0.1 | 0.0 | 0 (0 B) |

The risk levels agree between these runs. The local harness checks scoring and image extraction. The request figures come from the recorded Chromium run after preload.

The DevTools and X-Ray panels in the video are illustrations. In the live app, the header counter uses the page's Resource Timing entries recorded during the scan. DevTools can independently monitor browser requests.

Custom scans accept up to 50,000 characters of combined message, QR, and OCR text. Image files can be up to 16 MiB and 16 megapixels. Crop large images or scan long messages in smaller sections.

---

## 4. Benchmark (Measured Results & Anti-Leakage Protocol)

All figures below come directly from [`data/metrics.json`](./data/metrics.json), produced by `training/evaluate.py` on the strictly held-out evaluation split (`evaluated_at: 2026-12-20T21:37:20Z`). The live app's **Benchmarks & Offline Proof** tab imports that same file (`src/data/benchmark.ts`), so the on-screen figures cannot drift from the table below; F1 is rendered to 4 decimals (0.9565 / 0.6748 / 0.8837) and the F1-lift gate to +0.2817.

### Holdout Comparison (`N = 192`: 96 Malicious [36 Regular + 60 Zero-Shot Adversarial] / 96 Benign [80 Hard Negatives])

| Method | Precision | Recall | **F1 Score** | Adversarial Recall (60) | Benign FPR (96) | Hard-Neg FPR (80) | Holdout-Only Brand Recall (52) | Avg Inference (CPU) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Keyword Baseline** *(Train-tuned cutoff `>= 3` hits)* | 0.8209 | 0.5729 | **0.6748** | 0.3833 (38.3%) | 0.1250 (12.5%) | 0.1500 (15.0%) | 0.3654 | 1.59 ms |
| **Deterministic Only** *(Layer 1 heuristics)* | 1.0000 | 0.7917 | **0.8837** | 0.7667 (76.7%) | 0.0000 (0.0%) | 0.0000 (0.0%) | 0.6538 | 0.004 ms |
| **VeilCheck Hybrid** *(L1 + L2A ONNX + L3, `L2B = 0`)* | **1.0000** | **0.9167** | **0.9565** | **0.8667 (86.7%)** | **0.0000 (0.0%)** | **0.0000 (0.0%)** | **0.8462** | 0.07 ms |

### Acceptance Gates (`all_gates_passed: true`)

| Gate | Target | Measured | Status |
|---|---|---|---|
| Hybrid F1 lift over Keyword Baseline | `>= +0.15` | **`+0.2817`** (`0.9565 - 0.6748`) | **PASS** |
| Zero-Shot Adversarial Recall (`N = 60`) | `>= 0.80` | **`0.8667`** (`52 / 60`) | **PASS** |
| Benign False Positive Rate (`N = 96`) | `<= 0.05` | **`0.0000`** (`0 / 96`) | **PASS** |
| ONNX vs. fallback formula, evaluated in Python on rounded holdout scores | `<= 0.2 pts` | **`0.1000 pts`** max diff | **PASS** |

### Adversarial Recall by Type (Holdout, `N = 60`)

| Adversarial Evasion Type | Keyword Baseline | Deterministic Only (L1) | **VeilCheck Hybrid (L1+L2A+L3)** |
|---|---:|---:|---:|
| `homoglyph` (Cyrillic lookalikes) | 2 / 10 (20.0%) | 9 / 10 (90.0%) | **10 / 10 (100.0%)** |
| `zero_width_bidi` (ZWSP / ZWNJ / RLO) | 6 / 10 (60.0%) | 9 / 10 (90.0%) | **10 / 10 (100.0%)** |
| `leetspeak_mask` (`P@yP4l`, masked kanji) | 7 / 10 (70.0%) | 10 / 10 (100.0%) | **10 / 10 (100.0%)** |
| `url_evasion` (`@`-trick, Punycode, subdomains) | 8 / 10 (80.0%) | 8 / 10 (80.0%) | **10 / 10 (100.0%)** |
| `image_qr_ocr` (Synthetic QR + OCR payload) | 0 / 10 (0.0%) | 10 / 10 (100.0%) | **10 / 10 (100.0%)** |
| `paraphrase_no_kw` (Keyword-free euphemisms) | 0 / 10 (0.0%) | 0 / 10 (0.0%) | **2 / 10 (20.0%)** \* |

The CPU benchmark uses Layer 1 + Layer 2A ONNX + Layer 3 with MiniLM disabled. Image-tagged rows use supplied QR and OCR strings. The live parcel preset exercises image decoding. The hybrid missed 8 of 10 keyword-free paraphrases and recorded 0 false positives across 96 benign holdout rows. These results describe the synthetic holdout.

### Dataset Specification & Leak Prevention

- **480 strictly synthetic samples** generated deterministically (`SEED = 20261221`, [`scripts/generate-dataset.ts`](./scripts/generate-dataset.ts)): 240 malicious (6 categories: delivery smishing, account phishing, bilingual *yami-baito*, fake tech support, crypto/lottery giveaway, Quishing payloads) and 240 benign (200 = **83.3% Hard Negatives** containing legit brand names, urgent deadlines, or security advice).
- **Template-Family Disjoint Split:** 120 independent template families (10 per category) are partitioned *before* generation into **Train (288 samples, 6 families/category, 0 adversarial)** and **Holdout (192 samples, 4 families/category, 60 zero-shot adversarial)**.
- **Unseen Brand Holdout:** 4 of 20 monitored brands (`DHL`, `Netflix`, `Rakuten`, `FedEx`) appear *only* in Holdout malicious samples (`52` cases) to verify Levenshtein structural generalization rather than brand memorization.
- **Fail-Closed Leak Assertions:** Both `training/train.py` and `training/evaluate.py` enforce `train_template_families ∩ holdout_template_families == ∅`, zero cross-split SHA-256 text duplicates, and zero adversarial/holdout-brand samples in Train before executing (`leak_assertions_passed: true`). Hyperparameters (`C = 2.0` via 5-fold `StratifiedGroupKFold`), Platt calibration, and 20 bootstrap models are fit exclusively inside Train.
- **Data Safety:** All URLs in `data/dataset.jsonl` use RFC 2606 reserved domains (`.example` / `.invalid` / `.test`) or RFC 5737 test IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), and all phone numbers use fictional `555-01xx` ranges. No real victim messages or PII are included.
- **Presets:** the 8 in-app presets follow the same rule with two deliberate, documented exceptions — Preset 5 uses the **official `amazon.com`** as the benign hard negative, and Preset 8 uses the real shortener domain **`bit.ly` with a non-existent path** (`/claim-eth-example`) so the shortener detector has something realistic to catch. **No URL in any message, preset, or benchmark row is ever fetched** — analysis is text-only, and the app's own network counter stays at `0 (0 B)`.

---

## 5. Screenshots

The first three images show the app in Chromium. The forensic analysis screenshot shows the network counter after an offline scan. The benchmark still comes from the demo video and shows the results stored in `data/metrics.json`.

Gallery image dimensions are `01` 2560×1720, `02` 2800×2040, `03` 2560×1704, and `04` 1920×840. The separate `00` submission thumbnail is a 1200×800 graphic that rounds F1 to `0.957` and the lift to `+0.282`. Its `0/80` line counts hard negatives within the full set of 96 benign holdout cases, which had 0 false positives.

### Top Overview & 8 Synthetic Presets
The readiness indicators show `L1+L2A ONNX`, `MiniLM Ready`, `OCR Ready (eng)`, and `Offline Ready`, with `Last scan network requests: 0 (0 B)`.
![VeilCheck Home Overview](./docs/screenshots/01-home-overview.png)

### Live Forensic Analysis — Preset 2 (Bilingual *Yami-Baito* DM, Offline)
Risk gauge at 100.0 with ±1.5 points of displayed uncertainty, the 4-stage attack chain (4/4 active), the prior, L2A, L2B, and chain score contributions, and `Last scan network requests: 0 (0 B)`.
![VeilCheck Forensic Analysis](./docs/screenshots/02-forensic-analysis.png)

### Family Warning Card Panel (Exports a Local 1080×740 PNG)
Plain-language 3-point alert rendered on a local HTML5 Canvas, with the `Download PNG Card` button.
![VeilCheck Family Warning Card](./docs/screenshots/03-family-warning-card.png)

### Holdout Benchmark Comparison
The video still shows Hybrid F1 of 0.9565, adversarial recall of 86.7%, and benign FPR of 0.0% on the 192-case holdout.
![Holdout benchmark comparing F1, adversarial recall, and benign false positive rate](./docs/screenshots/04-benchmark-gates.png)

---

## 6. Usage & Reproducing Locally

### Prerequisites
- **Node.js** and **npm**. Use the tested Node.js `24.22.1` and npm `10.9.4` to reproduce the steps below.
- **Python 3.12** for retraining and evaluating the holdout. See the [training setup](#reproduce-the-dataset-model-training-and-holdout-benchmark) for the verified dependency versions.

### Run the Web App Locally

```bash
git clone https://github.com/YamaTro/veilcheck.git
cd veilcheck
npm ci
npm run dev          # Open the URL printed by Vite, usually http://localhost:5173/veilcheck/
```

### Run Tests, Typecheck, and Production Build

Verified test result is **81/81 tests passed across 12 files**.

```bash
npm run typecheck    # tsc --noEmit
npm test             # Vitest unit and integration suite
npm run build        # Typecheck + production Vite bundle to dist/
npm run preview      # Open the URL printed by Vite, usually http://localhost:4173/veilcheck/
```

### Reproduce the Dataset, Model Training, and Holdout Benchmark

Run these commands from the repository root after installing the Node dependencies. The pipeline overwrites the generated data in `data/` and Layer 2A model files in `public/models/`. Use a separate checkout if you need to keep the bundled artifacts intact.

```bash
# Set up Python dependencies (Bash on Linux or macOS)
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install numpy==2.5.5 scikit-learn==1.10.0 skl2onnx==1.21.0 onnx==1.24.0 onnxruntime==1.32.0

# 1. Regenerate deterministic 480-sample synthetic dataset (seed 20261221)
npm run generate-dataset

# 2. Extract single-source 34-dim structural feature matrix via src/core/features.ts
npm run extract-features -- --input data/dataset.jsonl --output data/features.jsonl

# 3. Train calibrated Layer 2A ONNX + 20-model bootstrap ensemble on CPU
python3 training/train.py

# 4. Run fail-closed leak assertions & Holdout evaluation -> data/metrics.json
npm run eval         # runs: python3 training/evaluate.py
```

---

## 7. Tech Stack

- **Frontend & Visualization:** React 19, TypeScript 5, Vite 6, plain CSS (zero external web fonts/CDNs), inline SVG (Risk Gauge, 4-stage Attack Chain, 5-axis Tactics Radar), HTML5 Canvas 2D (1080×740 Family Warning Card PNG export)
- **Browser-Native ML & Multimodal Engines:**
  - `onnxruntime-web` (single-threaded same-origin WASM) — executes Layer 2A `l2a_model.onnx`
  - `@huggingface/transformers` v4 — executes same-origin quantized `Xenova/all-MiniLM-L6-v2` (q8 ONNX) inside a dedicated Web Worker
  - `tesseract.js` v7 — same-origin English LSTM OCR (`eng.traineddata.gz`)
  - `jsqr` — pure JavaScript QR code decoding
- **Offline CPU Training & Evaluation Pipeline:** Python 3, `scikit-learn` (`StandardScaler`, `LogisticRegression`, `StratifiedGroupKFold`), `skl2onnx` (opset 15), `onnxruntime`
- **Testing & Deployment:** Vitest, GitHub Actions, GitHub Pages

---

## 8. Built During ForgeHacks December 2026 & Attribution

- **Original Work Created During the Hackathon (from 2026-12-20 12:00 PM ET / 2026-12-21 02:00 JST onward):**
  All VeilCheck application source code (`src/`), single-source 34-feature forensic extractor (`src/core/features.ts`), deterministic 480-sample synthetic dataset generator (`scripts/generate-dataset.ts`), Layer 2A calibrated ONNX + 20-model bootstrap training & Holdout evaluation scripts (`training/`), Layer 3 attack-chain graph & Bayesian log-odds scoring engine (`src/core/scoring.ts`), Layer 4 UI components, local Canvas Family Warning Card generator, 6-Attack Adversarial Stress Test, 8 synthetic presets, and automated test suite (`tests/`) were created from scratch during the official ForgeHacks December 2026 build window (verifiable via initial Git commit `9cc2c5a` at `2026-12-20 17:01:52 UTC` / `2026-12-21 02:01:52 JST`).
- **Pre-Trained Open-Source Models & Runtimes Used:**
  VeilCheck bundles the following pre-trained open-source models and libraries as local, same-origin execution primitives (no external API calls):
  - [`Xenova/all-MiniLM-L6-v2`](https://huggingface.co/Xenova/all-MiniLM-L6-v2) (quantized ONNX export of `sentence-transformers/all-MiniLM-L6-v2`) — Apache-2.0
  - [`Tesseract.js`](https://github.com/naptha/tesseract.js) & `eng.traineddata` — Apache-2.0
  - [`jsQR`](https://github.com/cozmo/jsQR) — Apache-2.0
  - [`@huggingface/transformers`](https://github.com/huggingface/transformers.js) — Apache-2.0
  - [`ONNX Runtime Web`](https://github.com/microsoft/onnxruntime) — MIT
  - [`React`](https://react.dev/) & [`Vite`](https://vite.dev/) — MIT

---

## 9. License

This project is licensed under the **MIT License** — see [`LICENSE`](./LICENSE) for details.
