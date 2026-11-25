import type { UnicodeAnomaly } from "../types.js";

const BIDI_CODEPOINTS = new Set([
  0x061c, // Arabic Letter Mark
  0x200e, // Left-to-Right Mark
  0x200f, // Right-to-Left Mark
  0x202a, // LRE
  0x202b, // RLE
  0x202c, // PDF
  0x202d, // LRO
  0x202e, // RLO
  0x2066, // LRI
  0x2067, // RLI
  0x2068, // FSI
  0x2069, // PDI
]);

const ZERO_WIDTH_CODEPOINTS = new Set([
  0x00ad, // Soft Hyphen
  0x034f, // Combining Grapheme Joiner
  0x180e, // Mongolian Vowel Separator
  0x200b, // Zero Width Space
  0x200c, // Zero Width Non-Joiner
  0x200d, // Zero Width Joiner
  0x2060, // Word Joiner
  0x2061, // Function Application
  0x2062, // Invisible Times
  0x2063, // Invisible Separator
  0x2064, // Invisible Plus
  0xfeff, // Zero Width No-Break Space / BOM
]);

function isUnicodeTag(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function isVariationSelector(cp: number): boolean {
  return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}

function formatCodePoint(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

/**
 * Decodes ASCII text smuggled via the Unicode Tags block (U+E0020..U+E007E).
 */
export function decodeUnicodeTags(text: string): string {
  let decoded = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      decoded += String.fromCharCode(cp - 0xe0000);
    } else if (cp === 0xe000a) {
      decoded += "\n";
    }
  }
  return decoded;
}

/**
 * Detects hidden Unicode steganography, Unicode tag smuggling, Trojan Source
 * bidi overrides, zero-width characters, and suspicious variation selector runs.
 */
export function detectUnicodeAnomalies(text: string): UnicodeAnomaly[] {
  const anomalies: UnicodeAnomaly[] = [];
  const tagCps: number[] = [];
  let firstTagOffset = -1;

  const bidiCps: number[] = [];
  let firstBidiOffset = -1;

  const zwCps: number[] = [];
  let firstZwOffset = -1;

  const vsCps: number[] = [];
  let firstVsOffset = -1;

  let offset = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;

    if (isUnicodeTag(cp)) {
      if (firstTagOffset === -1) firstTagOffset = offset;
      tagCps.push(cp);
    } else if (BIDI_CODEPOINTS.has(cp)) {
      if (firstBidiOffset === -1) firstBidiOffset = offset;
      bidiCps.push(cp);
    } else if (ZERO_WIDTH_CODEPOINTS.has(cp)) {
      if (firstZwOffset === -1) firstZwOffset = offset;
      zwCps.push(cp);
    } else if (isVariationSelector(cp)) {
      if (firstVsOffset === -1) firstVsOffset = offset;
      vsCps.push(cp);
    }

    offset += ch.length;
  }

  if (tagCps.length > 0) {
    const decodedPayload = decodeUnicodeTags(text).trim();
    anomalies.push({
      kind: "unicode-tag",
      codePoints: [...new Set(tagCps.slice(0, 12).map(formatCodePoint))],
      count: tagCps.length,
      offset: firstTagOffset,
      ...(decodedPayload.length > 0 ? { decodedPayload } : {}),
    });
  }

  if (bidiCps.length > 0) {
    anomalies.push({
      kind: "bidi-override",
      codePoints: [...new Set(bidiCps.map(formatCodePoint))],
      count: bidiCps.length,
      offset: firstBidiOffset,
    });
  }

  if (zwCps.length > 0) {
    anomalies.push({
      kind: "zero-width",
      codePoints: [...new Set(zwCps.map(formatCodePoint))],
      count: zwCps.length,
      offset: firstZwOffset,
    });
  }

  // Flag variation selector smuggling only when used in suspicious multi-char clusters (>= 3).
  if (vsCps.length >= 3) {
    anomalies.push({
      kind: "variation-selector",
      codePoints: [...new Set(vsCps.slice(0, 10).map(formatCodePoint))],
      count: vsCps.length,
      offset: firstVsOffset,
    });
  }

  return anomalies;
}

/**
 * Strips invisible zero-width and Unicode tag characters to normalize obfuscated strings.
 */
export function stripInvisibleCharacters(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (isUnicodeTag(cp) || ZERO_WIDTH_CODEPOINTS.has(cp) || BIDI_CODEPOINTS.has(cp)) {
      continue;
    }
    out += ch;
  }
  return out;
}
