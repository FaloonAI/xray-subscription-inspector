import { decryptLink } from '@incy/link-encoder';
import type { LinkDecodeResult } from './types.js';

/**
 * Decodes an input string that may be an `incy://crypt1/...` deep link,
 * a `happ://routing/...` link, an HTTP(S) subscription URL, or a raw payload.
 */
export function decodeInputLink(input: string): LinkDecodeResult {
  const trimmed = input.trim();
  const warnings: string[] = [];

  if (!trimmed) {
    return {
      originalInput: input,
      kind: 'raw-payload',
      warnings,
      error: 'Input is empty.',
    };
  }

  if (/^incy:\/\/crypt1\//i.test(trimmed)) {
    try {
      const decoded = decryptLink(trimmed);
      return {
        originalInput: input,
        kind: 'incy',
        decodedUrl: decoded.url,
        incyMeta: {
          name: decoded.name,
          version: 1,
        },
        warnings,
      };
    } catch (err) {
      return {
        originalInput: input,
        kind: 'incy',
        warnings,
        error: `Failed to decode INCY link: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  if (/^incy:\/\//i.test(trimmed)) {
    return {
      originalInput: input,
      kind: 'incy',
      warnings,
      error: 'Unsupported INCY link scheme. Only incy://crypt1/... is supported.',
    };
  }

  if (/^happ:\/\/routing\//i.test(trimmed)) {
    return {
      originalInput: input,
      kind: 'happ-routing',
      happProfileRaw: trimmed,
      warnings,
    };
  }

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return {
          originalInput: input,
          kind: 'http-url',
          warnings,
          error: `Unsupported URL protocol: ${parsed.protocol}`,
        };
      }
      return {
        originalInput: input,
        kind: 'http-url',
        decodedUrl: parsed.toString(),
        warnings,
      };
    } catch {
      return {
        originalInput: input,
        kind: 'http-url',
        warnings,
        error: 'Malformed HTTP(S) URL.',
      };
    }
  }

  return {
    originalInput: input,
    kind: 'raw-payload',
    warnings,
  };
}
