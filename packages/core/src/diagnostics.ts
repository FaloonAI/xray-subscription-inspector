import type {
  ConfigValidationResult,
  DiagnosticItem,
  FormatDetectionResult,
  HappRoutingParseResult,
  LinkDecodeResult,
  ParsedHeadersResult,
  ParsedProxyUri,
  RoutingAnalysisResult,
  SubscriptionFetchResult,
} from './types.js';

export interface BuildDiagnosticsInput {
  linkDecode?: LinkDecodeResult;
  fetch?: SubscriptionFetchResult;
  headers: ParsedHeadersResult;
  format: FormatDetectionResult;
  parsedUris: ParsedProxyUri[];
  routing?: RoutingAnalysisResult;
  happRouting?: HappRoutingParseResult;
  validation: ConfigValidationResult;
}

/**
 * Aggregates all inspection findings into structured diagnostics.
 */
export function buildDiagnostics(input: BuildDiagnosticsInput): DiagnosticItem[] {
  const items: DiagnosticItem[] = [];
  let seq = 1;
  const add = (
    severity: DiagnosticItem['severity'],
    category: DiagnosticItem['category'],
    title: string,
    message: string,
    details?: Record<string, unknown>,
  ) => {
    items.push({
      id: `diag-${seq++}`,
      severity,
      category,
      title,
      message,
      details,
    });
  };

  if (input.linkDecode?.error) {
    add('error', 'link', 'Link Decode Error', input.linkDecode.error);
  } else if (input.linkDecode?.kind === 'incy') {
    add(
      'info',
      'link',
      'INCY Deep Link Decoded',
      `Decoded incy://crypt1 link${input.linkDecode.incyMeta?.name ? ` (${input.linkDecode.incyMeta.name})` : ''} using official @incy/link-encoder.`,
    );
  }

  if (input.fetch) {
    if (input.fetch.error) {
      add('error', 'fetch', 'Subscription Fetch Failed', input.fetch.error, {
        status: input.fetch.status,
      });
    } else {
      add(
        'info',
        'fetch',
        'Subscription Fetched',
        `HTTP ${input.fetch.status} (${input.fetch.byteLength} bytes in ${input.fetch.elapsedMs} ms, ${input.fetch.redirects.length} redirect(s)).`,
      );
    }
  }

  if (input.headers.hwid.maxDevicesReached) {
    add(
      'error',
      'hwid',
      'HWID Max Devices Reached',
      input.headers.hwid.summary,
    );
  } else if (input.headers.hwid.notSupported) {
    add(
      'warning',
      'hwid',
      'HWID Required / Not Provided',
      input.headers.hwid.summary,
    );
  } else if (input.headers.hwid.active) {
    add('info', 'hwid', 'HWID Enforcement Active', input.headers.hwid.summary);
  }

  if (input.headers.uiRestrictions.hideSettings) {
    add(
      'warning',
      'ui-restriction',
      'Client UI Restriction Header (hide-settings)',
      input.headers.uiRestrictions.note,
      { rawValue: input.headers.uiRestrictions.hideSettingsRaw },
    );
  }

  if (input.validation.completeness.isReconstructed) {
    add(
      'warning',
      'completeness',
      'Reconstructed Xray Configuration',
      'No native Xray JSON was returned; outbounds were reconstructed from proxy URIs. Routing, DNS, balancers, and server-side settings are not invented.',
    );
  }

  if (!input.validation.completeness.remnawaveAdminTemplateAvailable) {
    add(
      'info',
      'completeness',
      'Remnawave Admin Template Unavailable',
      input.validation.completeness.remnawaveAdminTemplateNote,
    );
  }

  if (input.happRouting?.detected) {
    add(
      'info',
      'happ',
      'Happ Routing Profile Detected',
      `Decoded Happ routing profile (${input.happRouting.variant ?? 'unknown'}) from ${input.happRouting.source}. Kept separate from native Xray routing.`,
    );
    for (const err of input.happRouting.validationErrors) {
      add('error', 'happ', 'Happ Profile Validation Error', err);
    }
  }

  for (const uri of input.parsedUris) {
    for (const w of uri.warnings) {
      add('warning', 'uri', `URI Notice (${uri.name})`, w);
    }
  }

  if (input.routing) {
    for (const ref of input.routing.brokenReferences) {
      add('error', 'routing', 'Broken Routing Reference', ref.reason, {
        source: ref.source,
        target: ref.target,
      });
    }
    for (const unreach of input.routing.unreachableRules) {
      add('warning', 'routing', `Unreachable Rule #${unreach.order}`, unreach.reason);
    }
  }

  return items;
}
