import type { RiskLevel, RiskScoringResult } from './scoring';
import type { FeatureExtractionResult } from './types';

export interface FamilyWarningCardInput {
  readonly scoring: RiskScoringResult;
  readonly features: FeatureExtractionResult;
  readonly qrPayload?: string | null;
}

export interface FamilyWarningCardData {
  readonly riskLevel: RiskLevel;
  readonly score: number;
  readonly uncertaintyHalfWidth: number;
  readonly verdictHeadline: string;
  readonly verdictSubline: string;
  readonly activeStages: readonly string[];
  /** Always 3 plain-language points explaining why this message is risky (or safe) without ML jargon. */
  readonly whyPoints: readonly [string, string, string];
  /** Concrete next steps for family members. */
  readonly safeActions: readonly [string, string, string];
  /** Sanitized, truncated preview of the scanned message. */
  readonly safeExcerpt: string;
  readonly qrDetected: boolean;
  readonly privacyStamp: string;
}

const INVISIBLE_STRIP_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

function sanitizeExcerpt(raw: string, maxChars = 140): string {
  const cleaned = raw.replace(INVISIBLE_STRIP_RE, '').replace(/\s+/g, ' ').trim();
  if (!cleaned) {
    return '(Image / QR code submission)';
  }
  if (cleaned.length <= maxChars) {
    return cleaned;
  }
  return `${cleaned.slice(0, maxChars - 1).trimEnd()}…`;
}

/**
 * Generates a plain-language Family Warning Card from local forensic results.
 * Designed for parents, older adults, and teens: zero ML jargon, zero external requests.
 */
export function buildFamilyWarningCard(
  input: FamilyWarningCardInput,
): FamilyWarningCardData {
  const { scoring, features, qrPayload } = input;
  const { normalization, urlAnalysis, signalAnalysis, qrAnalysis } = features.debug;
  const activeStages = scoring.chain.stages
    .filter((s) => s.active)
    .map((s) => s.label);

  const hasQr = Boolean(qrPayload) || qrAnalysis.hasQr;
  const totalEvasion =
    normalization.homoglyphCount +
    normalization.zeroWidthCount +
    normalization.bidiControlCount +
    normalization.obfuscationCount;

  const candidates: string[] = [];

  if (scoring.riskLevel === 'low') {
    if (urlAnalysis.hasOfficialBrandUrl) {
      candidates.push(
        'The web address points to a verified official domain rather than a lookalike site.',
      );
    } else if (urlAnalysis.urlCount === 0) {
      candidates.push(
        'No suspicious links, shortened redirects, or disguised web addresses were found.',
      );
    }

    if (signalAnalysis.negationContextCount > 0) {
      candidates.push(
        'It uses standard security reminder language and does not ask for your password, PIN, or payment.',
      );
    } else if (signalAnalysis.counts.personal_info === 0) {
      candidates.push(
        'It does not demand sensitive details such as passwords, bank PINs, one-time codes, or ID photos.',
      );
    }

    if (signalAnalysis.counts.external_app === 0 && totalEvasion === 0) {
      candidates.push(
        'No hidden lookalike characters or attempts to pull you into private chat apps were detected.',
      );
    }

    while (candidates.length < 3) {
      candidates.push(
        'Even low-risk messages should be double-checked through the official app if anything feels unusual.',
      );
    }
  } else {
    // Prioritize highest-impact, plain-English explanations tailored to actual forensic evidence
    if (totalEvasion > 0) {
      candidates.push(
        `Hidden disguise trick detected: ${totalEvasion} altered or invisible character(s) were used to slip past spam filters.`,
      );
    }

    if (hasQr && qrAnalysis.qrUrlRisk >= 0.25) {
      candidates.push(
        'The QR code secretly points to an unsafe web address (such as a raw server number or fake brand page).',
      );
    } else if (urlAnalysis.hasBrandImpersonation) {
      candidates.push(
        'The link pretends to belong to a trusted company, but its real web address is a lookalike fake.',
      );
    } else if (urlAnalysis.hasIpUrl || urlAnalysis.hasPunycodeUrl || urlAnalysis.hasAtTrickUrl) {
      candidates.push(
        'The link uses a deceptive web address trick to hide where it actually sends you.',
      );
    } else if (urlAnalysis.shortenerCount > 0) {
      candidates.push(
        'A shortened link hides the true destination so you cannot verify the website before tapping.',
      );
    }

    if (signalAnalysis.counts.personal_info > 0) {
      candidates.push(
        'It demands sensitive secrets — such as a PIN, password, verification code, ID photo, crypto seed, or upfront fee.',
      );
    }

    if (signalAnalysis.counts.external_app > 0) {
      candidates.push(
        'It tries to move you away from official channels into a private chat app (like Telegram or WhatsApp).',
      );
    }

    if (signalAnalysis.counts.urgency > 0) {
      candidates.push(
        'It uses high-pressure deadlines or threats (such as account suspension or sudden charges) to make you panic.',
      );
    }

    if (signalAnalysis.counts.excessive_reward > 0) {
      candidates.push(
        'It promises unrealistic fast money, easy phone tasks, or a surprise prize to hook your attention.',
      );
    }

    if (activeStages.length >= 2) {
      candidates.push(
        `It follows a classic multi-step scam playbook (${activeStages.join(' → ')}).`,
      );
    }

    if (candidates.length < 3) {
      candidates.push(
        'Its wording and structure closely match known social-engineering scams targeting everyday users.',
      );
    }
    if (candidates.length < 3) {
      candidates.push(
        'Legitimate banks, couriers, and employers never pressure you to share secrets or pay fees over chat.',
      );
    }
  }

  const whyPoints: readonly [string, string, string] = [
    candidates[0],
    candidates[1],
    candidates[2],
  ];

  const verdictHeadline =
    scoring.riskLevel === 'high'
      ? 'HIGH SCAM RISK — Do not reply, click, or pay'
      : scoring.riskLevel === 'caution'
        ? 'CAUTION — Verify independently before acting'
        : 'LOW RISK — No active scam pattern detected';

  const verdictSubline =
    scoring.riskLevel === 'high'
      ? 'This message shows strong signs of a scam designed to steal money or personal information.'
      : scoring.riskLevel === 'caution'
        ? 'Some suspicious patterns appeared. Check directly with the official organization before responding.'
        : 'No scam attack pattern was found, though you should always confirm unexpected requests officially.';

  const safeActions: readonly [string, string, string] =
    scoring.riskLevel === 'low'
      ? [
          'If this message mentions an account or delivery, open the official app directly to check.',
          'Never share passwords, one-time codes, or card PINs — even with messages that look routine.',
          'When in doubt, ask a family member before sending money or personal photos.',
        ]
      : [
          'Do NOT tap any links, scan QR codes, or call phone numbers listed inside this message.',
          'Never send PINs, passwords, one-time codes, ID card photos, gift cards, or crypto fees.',
          'Delete or block the sender. If worried about an account, open the official app or call the number on your card.',
        ];

  return {
    riskLevel: scoring.riskLevel,
    score: scoring.score,
    uncertaintyHalfWidth: scoring.uncertainty.halfWidth,
    verdictHeadline,
    verdictSubline,
    activeStages,
    whyPoints,
    safeActions,
    safeExcerpt: sanitizeExcerpt(features.debug.combinedText),
    qrDetected: hasQr,
    privacyStamp: 'Generated 100% locally by VeilCheck — zero data left this device.',
  };
}

/**
 * Formats a Family Warning Card as clean, copy-ready English text for SMS / WhatsApp / LINE / Email.
 */
export function formatWarningCardText(card: FamilyWarningCardData): string {
  const badge =
    card.riskLevel === 'high'
      ? '[HIGH SCAM RISK]'
      : card.riskLevel === 'caution'
        ? '[CAUTION]'
        : '[LOW RISK]';

  const stageLine =
    card.activeStages.length > 0
      ? `Scam pattern stages: ${card.activeStages.join(' -> ')}`
      : 'Scam pattern stages: None triggered';

  return [
    `VeilCheck Family Safety Alert ${badge}`,
    `${card.verdictHeadline}`,
    `Risk Score: ${card.score.toFixed(1)} / 100 (± ${card.uncertaintyHalfWidth.toFixed(1)})`,
    stageLine,
    '',
    'Why to be careful (3 key points):',
    `1. ${card.whyPoints[0]}`,
    `2. ${card.whyPoints[1]}`,
    `3. ${card.whyPoints[2]}`,
    '',
    'What to do next:',
    `- ${card.safeActions[0]}`,
    `- ${card.safeActions[1]}`,
    `- ${card.safeActions[2]}`,
    '',
    `Checked message excerpt: "${card.safeExcerpt}"`,
    card.privacyStamp,
  ].join('\n');
}

export interface CanvasTextMeasurer {
  measureText(text: string): { readonly width: number };
}

function truncateLineToWidth(
  ctx: CanvasTextMeasurer,
  text: string,
  maxWidth: number,
  ellipsis = '…',
): string {
  if (ctx.measureText(text).width <= maxWidth) {
    return text;
  }
  const chars = Array.from(text);
  let out = '';
  for (const ch of chars) {
    const candidate = out + ch;
    if (ctx.measureText(candidate + ellipsis).width <= maxWidth) {
      out = candidate;
    } else {
      break;
    }
  }
  const trimmed = out.trimEnd();
  return trimmed ? `${trimmed}${ellipsis}` : ellipsis;
}

/**
 * Wraps English, CJK (Japanese without spaces), and mixed strings to fit `maxWidth`
 * within `maxLines`. The final line always packs as many characters as fit before
 * appending `ellipsis`, preventing premature single-word or empty-line truncation.
 */
export function wrapCanvasText(
  ctx: CanvasTextMeasurer,
  text: string,
  maxWidth: number,
  maxLines = 3,
  ellipsis = '…',
): string[] {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (!normalized || maxLines <= 0) {
    return [];
  }

  const lines: string[] = [];
  let remaining = normalized;

  for (let lineIdx = 0; lineIdx < maxLines && remaining.length > 0; lineIdx += 1) {
    if (ctx.measureText(remaining).width <= maxWidth) {
      lines.push(remaining);
      remaining = '';
      break;
    }

    // Last allowed line: fill to maxWidth and append ellipsis cleanly
    if (lineIdx === maxLines - 1) {
      lines.push(truncateLineToWidth(ctx, remaining, maxWidth, ellipsis));
      remaining = '';
      break;
    }

    const chars = Array.from(remaining);
    let fitLen = 0;
    let buf = '';
    for (let i = 0; i < chars.length; i += 1) {
      const next = buf + chars[i];
      if (ctx.measureText(next).width <= maxWidth) {
        buf = next;
        fitLen = i + 1;
      } else {
        break;
      }
    }
    if (fitLen === 0) {
      fitLen = 1;
    }

    let breakIdx = fitLen;
    if (fitLen < chars.length && chars[fitLen] !== ' ') {
      // Prefer breaking on the last whitespace if the word following it fits on a line
      let lastSpace = -1;
      for (let i = fitLen - 1; i > 0; i -= 1) {
        if (chars[i] === ' ') {
          lastSpace = i;
          break;
        }
      }
      if (lastSpace > 0) {
        let nextWordEnd = chars.length;
        for (let i = lastSpace + 1; i < chars.length; i += 1) {
          if (chars[i] === ' ') {
            nextWordEnd = i;
            break;
          }
        }
        const nextWord = chars.slice(lastSpace + 1, nextWordEnd).join('');
        if (ctx.measureText(nextWord).width <= maxWidth) {
          breakIdx = lastSpace;
        }
      }
    }

    const lineText = chars.slice(0, breakIdx).join('').trimEnd();
    lines.push(lineText);
    remaining = chars.slice(breakIdx).join('').trimStart();
  }

  return lines;
}

function fillRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
): void {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.lineTo(x + w - r, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + r);
  ctx.lineTo(x + w, y + h - r);
  ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
  ctx.lineTo(x + r, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - r);
  ctx.lineTo(x, y + r);
  ctx.quadraticCurveTo(x, y, x + r, y);
  ctx.closePath();
  ctx.fill();
}

/**
 * Renders a crisp, print/share-ready 1080x740 Family Warning Card directly on a local Canvas 2D context.
 * Uses exclusively system fonts and vector shapes — zero external requests.
 */
export function renderWarningCardToCanvas(
  card: FamilyWarningCardData,
  canvas: HTMLCanvasElement,
): boolean {
  const W = 1080;
  const H = 740;
  canvas.width = W;
  canvas.height = H;

  const ctx = canvas.getContext('2d');
  if (!ctx) return false;

  const palette =
    card.riskLevel === 'high'
      ? {
          accent: '#DC2626',
          softBg: '#FEF2F2',
          softBorder: '#FECACA',
          badgeText: '#FFFFFF',
          label: 'HIGH SCAM RISK',
        }
      : card.riskLevel === 'caution'
        ? {
            accent: '#D97706',
            softBg: '#FFFBEB',
            softBorder: '#FDE68A',
            badgeText: '#FFFFFF',
            label: 'CAUTION — VERIFY FIRST',
          }
        : {
            accent: '#059669',
            softBg: '#ECFDF5',
            softBorder: '#A7F3D0',
            badgeText: '#FFFFFF',
            label: 'LOW RISK',
          };

  const sans =
    'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';

  // Clean high-contrast warm white card surface (legible on any phone chat app)
  ctx.fillStyle = '#F8FAFC';
  ctx.fillRect(0, 0, W, H);

  // Outer card frame
  ctx.fillStyle = '#FFFFFF';
  fillRoundedRect(ctx, 28, 28, W - 56, H - 56, 20);
  ctx.strokeStyle = '#CBD5E1';
  ctx.lineWidth = 2;
  ctx.stroke();

  // Top severity stripe
  ctx.fillStyle = palette.accent;
  fillRoundedRect(ctx, 28, 28, W - 56, 12, 6);

  // Header band
  ctx.fillStyle = '#0F172A';
  ctx.font = `700 22px ${sans}`;
  ctx.fillText('VeilCheck  |  Family Safety Warning Card', 64, 84);

  // Risk badge pill
  ctx.fillStyle = palette.accent;
  fillRoundedRect(ctx, W - 310, 56, 246, 42, 21);
  ctx.fillStyle = palette.badgeText;
  ctx.font = `800 16px ${sans}`;
  ctx.textAlign = 'center';
  ctx.fillText(palette.label, W - 187, 83);
  ctx.textAlign = 'left';

  // Verdict + Score panel
  ctx.fillStyle = palette.softBg;
  fillRoundedRect(ctx, 64, 112, W - 128, 108, 14);
  ctx.strokeStyle = palette.softBorder;
  ctx.lineWidth = 1.5;
  ctx.stroke();

  ctx.fillStyle = '#0F172A';
  ctx.font = `800 27px ${sans}`;
  ctx.fillText(card.verdictHeadline, 88, 156);

  ctx.fillStyle = '#334155';
  ctx.font = `500 17px ${sans}`;
  ctx.fillText(card.verdictSubline, 88, 188);

  // Score readout on right of verdict box
  ctx.fillStyle = palette.accent;
  ctx.font = `800 42px ${sans}`;
  ctx.textAlign = 'right';
  ctx.fillText(`${card.score.toFixed(0)}/100`, W - 88, 166);
  ctx.fillStyle = '#475569';
  ctx.font = `600 15px ${sans}`;
  ctx.fillText(`± ${card.uncertaintyHalfWidth.toFixed(1)} margin`, W - 88, 194);
  ctx.textAlign = 'left';

  // Section 1: 3 Plain-language points
  ctx.fillStyle = '#0F172A';
  ctx.font = `700 20px ${sans}`;
  ctx.fillText('Why to be careful — 3 key points', 64, 260);

  let y = 288;
  card.whyPoints.forEach((pt, index) => {
    // Number circle
    ctx.fillStyle = palette.accent;
    ctx.beginPath();
    ctx.arc(82, y + 8, 15, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = '#FFFFFF';
    ctx.font = `700 16px ${sans}`;
    ctx.textAlign = 'center';
    ctx.fillText(String(index + 1), 82, y + 14);
    ctx.textAlign = 'left';

    ctx.fillStyle = '#1E293B';
    ctx.font = `500 18px ${sans}`;
    const lines = wrapCanvasText(ctx, pt, W - 190, 2);
    lines.forEach((line, li) => {
      ctx.fillText(line, 112, y + 14 + li * 25);
    });
    y += Math.max(52, lines.length * 25 + 22);
  });

  // Divider
  ctx.strokeStyle = '#E2E8F0';
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.moveTo(64, y + 4);
  ctx.lineTo(W - 64, y + 4);
  ctx.stroke();

  // Section 2: Safe Actions
  const actionTop = y + 36;
  ctx.fillStyle = '#0F172A';
  ctx.font = `700 20px ${sans}`;
  ctx.fillText('What to do next', 64, actionTop);

  let ay = actionTop + 30;
  ctx.font = `500 17px ${sans}`;
  for (const act of card.safeActions) {
    ctx.fillStyle = '#0F766E';
    ctx.fillText('✓', 70, ay);
    ctx.fillStyle = '#1E293B';
    const lines = wrapCanvasText(ctx, act, W - 170, 2);
    lines.forEach((line, li) => {
      ctx.fillText(line, 98, ay + li * 22);
    });
    ay += Math.max(32, lines.length * 22 + 12);
  }

  // Footer strip: excerpt + zero-trust stamp
  ctx.fillStyle = '#F1F5F9';
  fillRoundedRect(ctx, 64, H - 104, W - 128, 54, 10);
  ctx.fillStyle = '#475569';
  ctx.font = `500 14px ${sans}`;
  const fullExcerpt = `Excerpt: "${card.safeExcerpt}"`;
  const excerptLine =
    ctx.measureText(fullExcerpt).width <= W - 160
      ? fullExcerpt
      : wrapCanvasText(ctx, `Excerpt: "${card.safeExcerpt}`, W - 160, 1, '…"')[0];
  ctx.fillText(excerptLine ?? '', 80, H - 81);
  ctx.fillStyle = '#0369A1';
  ctx.font = `700 13px ${sans}`;
  ctx.fillText(card.privacyStamp, 80, H - 60);
  return true;
}
