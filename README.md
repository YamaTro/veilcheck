# VeilCheck

**100% browser-native multimodal scam forensic engine — zero cloud calls, zero data leaves the device.**

Built for ForgeHacks December 2026 (AI + Cybersecurity track). VeilCheck inspects suspicious SMS, social media DMs (including Japanese/English *yami-baito* recruitment), and malicious QR codes (Quishing) entirely inside the browser, exposing hidden obfuscation and mapping the Lure -> Isolation -> Pressure -> Harvest attack chain.

---

## Architecture

VeilCheck uses a 4-layer client-side pipeline with no backend server and no external inference APIs:

1. **Layer 1 — Deterministic Forensics (`src/core/`)**: Unicode normalization (homoglyph detection/replacement, zero-width & Bidi control removal, leetspeak/masking normalization), structural URL forensics (without external URL expansion), bilingual EN/JA stylometric & intent signals, and pure QR decoding (`jsQR`).
2. **Layer 2 — Dual Local ML (`src/ml/`, Web Worker)**:
   - **2A**: Calibrated Logistic Regression trained on Layer 1 structural features (single-source feature extractor `src/core/features.ts`) + 20-model Bootstrap ensemble for uncertainty intervals.
   - **2B**: Quantized on-device sentence embeddings (`all-MiniLM-L6-v2`, served same-origin) scoring 5 psychological manipulation tactics.
3. **Layer 3 — Attack-Chain Graph & Bayesian Log-Odds (`src/graph/`)**: Maps signals into 4 attack stages (`Lure -> Isolation -> Pressure -> Harvest`) and integrates calibrated log-odds with bounded multi-stage interaction terms.
4. **Layer 4 — Explainable Zero-Trust UI (`src/ui/`)**: Single-screen English UI with Forensic X-Ray highlights, attack-chain diagram, tactic breakdown, live zero-network telemetry, and shareable Family Warning Card generation.

## Why NOT an LLM Wrapper

- **Zero Privacy Leak**: Victims often receive messages containing phone numbers, bank screens, or personal names. Sending them to a third-party cloud LLM exposes sensitive data. VeilCheck runs 100% locally.
- **Adversarial Resilience**: Simple keyword filters fail against Cyrillic homoglyphs, zero-width characters, and leetspeak. VeilCheck's deterministic forensic layer strips and highlights obfuscation before ML scoring.
- **Transparent & Calibrated**: Every risk score comes with highlighted evidence spans, attack-chain stages, and a bootstrap uncertainty interval—not an opaque black-box response.

## Offline Verification

All models, WASM runtimes, and English OCR data will be served same-origin with remote model fetching disabled (`allowRemoteModels = false`). Once loaded, switching DevTools to `Network = Offline` still completes text and QR scans with `0` outbound requests (`0 B`).

## Benchmark

Evaluation benchmarks (480 synthetic/masked samples including 60 zero-shot adversarial cases, comparing Keyword Baseline vs. Deterministic Only vs. VeilCheck Hybrid) will be published here once the training and evaluation pipeline is complete.

> **Data Ethics**: All evaluation datasets and demo presets use strictly synthetic data (RFC 2606 reserved domains, RFC 5737 test IPs, and fictional 555 numbers) or fully masked public patterns. No real victim messages or PII are used.

---

## Development (Session 1 — Layer 1 Forensic Core)

```bash
npm install
npm test
npm run build
npm run extract-features -- --input samples.jsonl --output features.jsonl
```

## License

MIT — see [LICENSE](./LICENSE).
