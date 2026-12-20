import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  extractFeatures,
  FEATURE_NAMES,
  FEATURE_SCHEMA_VERSION,
} from '../src/core/features';

interface InputRecord {
  readonly id?: string | number;
  readonly text?: string;
  readonly qr_payload?: string | null;
  readonly qrPayload?: string | null;
  readonly ocr_text?: string | null;
  readonly ocrText?: string | null;
  readonly label?: number | string | null;
  readonly split?: string | null;
  readonly category?: string | null;
  readonly template_family?: string | null;
  readonly adversarial_type?: string | null;
}

interface CliOptions {
  inputPath?: string;
  outputPath?: string;
  format?: 'jsonl' | 'csv';
}

function parseArgs(argv: readonly string[]): CliOptions {
  const opts: CliOptions = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--input' || arg === '-i') {
      opts.inputPath = argv[++i];
    } else if (arg === '--output' || arg === '-o') {
      opts.outputPath = argv[++i];
    } else if (arg === '--format' || arg === '-f') {
      const fmt = argv[++i];
      if (fmt !== 'jsonl' && fmt !== 'csv') {
        throw new Error(`Unsupported --format '${fmt}'. Expected 'jsonl' or 'csv'.`);
      }
      opts.format = fmt;
    } else if (arg === '--help' || arg === '-h') {
      printUsage();
      process.exit(0);
    }
  }
  return opts;
}

function printUsage(): void {
  console.log(
    [
      'VeilCheck Single-Source Feature Extractor CLI',
      `Schema Version: ${FEATURE_SCHEMA_VERSION} (${FEATURE_NAMES.length} features)`,
      '',
      'Usage:',
      '  npm run extract-features -- --input <in.jsonl> --output <out.jsonl|out.csv> [--format jsonl|csv]',
    ].join('\n'),
  );
}

function csvEscape(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '';
  const str = String(value);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function main(): void {
  const opts = parseArgs(process.argv.slice(2));
  if (!opts.inputPath || !opts.outputPath) {
    printUsage();
    process.exit(1);
  }

  const resolvedInput = path.resolve(opts.inputPath);
  const resolvedOutput = path.resolve(opts.outputPath);
  const format: 'jsonl' | 'csv' =
    opts.format ?? (resolvedOutput.toLowerCase().endsWith('.csv') ? 'csv' : 'jsonl');

  const rawContent = fs.readFileSync(resolvedInput, 'utf8');
  const lines = rawContent
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  const records: InputRecord[] = lines.map((line, idx) => {
    try {
      return JSON.parse(line) as InputRecord;
    } catch (err) {
      throw new Error(
        `Invalid JSON on line ${idx + 1} of ${opts.inputPath}: ${(err as Error).message}`,
      );
    }
  });

  const outLines: string[] = [];
  if (format === 'csv') {
    const header = [
      'id',
      'label',
      'split',
      'category',
      'template_family',
      'adversarial_type',
      'schema_version',
      ...FEATURE_NAMES,
    ];
    outLines.push(header.join(','));
  }

  let totalExtractMs = 0;
  let maxExtractMs = 0;

  for (let i = 0; i < records.length; i += 1) {
    const rec = records[i];
    const id = rec.id ?? `sample_${i + 1}`;
    const text = typeof rec.text === 'string' ? rec.text : '';
    const qrPayload = rec.qr_payload ?? rec.qrPayload ?? null;
    const ocrText = rec.ocr_text ?? rec.ocrText ?? null;

    const t0 = performance.now();
    const extracted = extractFeatures({ text, qrPayload, ocrText });
    const elapsed = performance.now() - t0;

    totalExtractMs += elapsed;
    if (elapsed > maxExtractMs) {
      maxExtractMs = elapsed;
    }

    // Fail-closed finiteness check
    if (
      extracted.vector.length !== FEATURE_NAMES.length ||
      !extracted.vector.every((v) => Number.isFinite(v))
    ) {
      throw new Error(`Non-finite or invalid feature vector for record '${id}'`);
    }

    if (format === 'csv') {
      const row = [
        csvEscape(id),
        csvEscape(rec.label),
        csvEscape(rec.split),
        csvEscape(rec.category),
        csvEscape(rec.template_family),
        csvEscape(rec.adversarial_type),
        csvEscape(extracted.schemaVersion),
        ...extracted.vector.map((v) => String(v)),
      ];
      outLines.push(row.join(','));
    } else {
      outLines.push(
        JSON.stringify({
          id,
          label: rec.label ?? null,
          split: rec.split ?? null,
          category: rec.category ?? null,
          template_family: rec.template_family ?? null,
          adversarial_type: rec.adversarial_type ?? null,
          schema_version: extracted.schemaVersion,
          feature_names: extracted.featureNames,
          vector: extracted.vector,
        }),
      );
    }
  }

  fs.mkdirSync(path.dirname(resolvedOutput), { recursive: true });
  fs.writeFileSync(resolvedOutput, `${outLines.join('\n')}\n`, 'utf8');

  const count = records.length;
  const avgMs = count > 0 ? totalExtractMs / count : 0;

  console.log(
    JSON.stringify({
      status: 'ok',
      format,
      count,
      schemaVersion: FEATURE_SCHEMA_VERSION,
      featureCount: FEATURE_NAMES.length,
      totalMs: Number(totalExtractMs.toFixed(3)),
      avgMsPerSample: Number(avgMs.toFixed(4)),
      maxMsPerSample: Number(maxExtractMs.toFixed(4)),
    }),
  );
}

main();
