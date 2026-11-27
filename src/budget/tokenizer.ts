/**
 * Deterministic BPE-calibrated token estimator (modeled after cl100k_base / o200k_base).
 * Zero external dependencies and zero LLM API calls.
 */

const TOKEN_SEGMENT_REGEX =
  /'(?:s|t|re|ve|m|ll|d)|[A-Za-z]+|\d+|[^\sA-Za-z\d]+|\s+/gi;

function isCjkCodePoint(cp: number): boolean {
  return (
    (cp >= 0x4e00 && cp <= 0x9fff) ||
    (cp >= 0x3400 && cp <= 0x4dbf) ||
    (cp >= 0x3040 && cp <= 0x30ff) ||
    (cp >= 0xac00 && cp <= 0xd7af)
  );
}

/**
 * Splits a camelCase or PascalCase ASCII word into sub-words for accurate BPE sizing.
 */
function splitCamelWord(word: string): string[] {
  return word.split(/(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/).filter(Boolean);
}

/**
 * Estimates BPE token count for arbitrary text deterministically.
 */
export function estimateTokens(text: string): number {
  if (!text) return 0;

  let tokens = 0;
  const matches = text.match(TOKEN_SEGMENT_REGEX);
  if (!matches) return 0;

  for (const segment of matches) {
    // Whitespace: single spaces merge into adjacent BPE tokens; newlines/indentation add tokens.
    if (/^\s+$/.test(segment)) {
      const newlines = (segment.match(/\n/g) ?? []).length;
      if (newlines > 0) {
        tokens += newlines;
        const trailingSpaces = segment.length - newlines;
        if (trailingSpaces >= 4) {
          tokens += Math.floor(trailingSpaces / 4);
        }
      } else if (segment.length >= 4) {
        tokens += Math.floor(segment.length / 4);
      }
      continue;
    }

    // ASCII letters (words, identifiers, camelCase)
    if (/^[A-Za-z']+$/.test(segment)) {
      const parts = splitCamelWord(segment);
      for (const part of parts) {
        if (part.length <= 7) {
          tokens += 1;
        } else {
          tokens += Math.ceil(part.length / 4.8);
        }
      }
      continue;
    }

    // Digits: cl100k groups up to 3 consecutive digits per token
    if (/^\d+$/.test(segment)) {
      tokens += Math.ceil(segment.length / 3);
      continue;
    }

    // Punctuation & non-ASCII symbols
    let asciiPunctRun = 0;
    for (const ch of segment) {
      const cp = ch.codePointAt(0);
      if (cp === undefined) continue;
      if (cp < 0x80) {
        asciiPunctRun++;
      } else {
        if (asciiPunctRun > 0) {
          tokens += Math.ceil(asciiPunctRun / 2);
          asciiPunctRun = 0;
        }
        if (isCjkCodePoint(cp)) {
          tokens += 1.5;
        } else if (cp > 0xffff) {
          // Emoji / supplementary plane characters typically take 2-3 BPE tokens
          tokens += 2.5;
        } else {
          tokens += 1.25;
        }
      }
    }
    if (asciiPunctRun > 0) {
      // JSON structural punctuation clusters like `":{"` or `"],` average ~1.8 chars/token
      tokens += Math.ceil(asciiPunctRun / 1.8);
    }
  }

  return Math.max(1, Math.round(tokens));
}

/**
 * Estimates the token footprint of a JSON value when serialized into an LLM
 * tool-definition context payload.
 */
export function estimateJsonTokens(value: unknown): number {
  if (value === undefined || value === null) return 0;
  return estimateTokens(JSON.stringify(value));
}
