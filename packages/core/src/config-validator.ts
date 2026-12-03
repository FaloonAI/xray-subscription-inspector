import type {
  CompletenessClassification,
  CompletenessLevel,
  ConfigValidationResult,
  FormatDetectionResult,
  HappRoutingParseResult,
  ParsedProxyUri,
  RoutingAnalysisResult,
  XrayAnalysisResult,
} from './types.js';

export interface ValidateConfigInput {
  hasRawServerResponse: boolean;
  format: FormatDetectionResult;
  parsedUris: ParsedProxyUri[];
  xray?: XrayAnalysisResult;
  routing?: RoutingAnalysisResult;
  happRouting?: HappRoutingParseResult;
  isReconstructed: boolean;
}

/**
 * Classifies the configuration across all 7 completeness levels and validates structure
 * without inventing missing routing, DNS, balancer, or server settings.
 */
export function validateAndClassifyConfig(input: ValidateConfigInput): ConfigValidationResult {
  const presentLevels: CompletenessLevel[] = [];
  const errors: string[] = [];
  const warnings: string[] = [];

  if (input.hasRawServerResponse) {
    presentLevels.push('raw_server_response');
  }

  if (input.format.isBase64Wrapped || input.format.decodedText) {
    presentLevels.push('decoded_subscription');
  }

  if (input.parsedUris.length > 0) {
    presentLevels.push('uri_list');
  }

  const hasFullXrayConfig = Boolean(input.xray && !input.isReconstructed);
  if (hasFullXrayConfig) {
    presentLevels.push('full_xray_json');
  }

  const hasHappRoutingProfile = Boolean(input.happRouting?.detected);
  if (hasHappRoutingProfile) {
    presentLevels.push('app_routing_profile');
  }

  if (input.isReconstructed) {
    presentLevels.push('reconstructed_config');
  }

  const remnawaveAdminTemplateAvailable = Boolean(input.xray?.remnawaveBlockPresent);
  if (remnawaveAdminTemplateAvailable) {
    presentLevels.push('remnawave_admin_template');
  }

  let primaryLevel: CompletenessLevel = 'raw_server_response';
  if (remnawaveAdminTemplateAvailable) {
    primaryLevel = 'remnawave_admin_template';
  } else if (hasFullXrayConfig) {
    primaryLevel = 'full_xray_json';
  } else if (input.isReconstructed) {
    primaryLevel = 'reconstructed_config';
  } else if (hasHappRoutingProfile) {
    primaryLevel = 'app_routing_profile';
  } else if (input.parsedUris.length > 0) {
    primaryLevel = 'uri_list';
  } else if (input.format.isBase64Wrapped) {
    primaryLevel = 'decoded_subscription';
  }

  if (input.isReconstructed) {
    warnings.push(
      'This Xray JSON configuration was reconstructed solely from proxy URIs. Missing routing rules, DNS, balancers, and server-side settings are NOT invented.',
    );
  }

  const remnawaveAdminTemplateNote = remnawaveAdminTemplateAvailable
    ? 'Remnawave template directives ("remnawave" block) are present in this payload.'
    : 'Original Remnawave administrative template is not available in the client subscription response (Remnawave strips admin template directives when rendering client configs).';

  if (input.routing) {
    for (const ref of input.routing.brokenReferences) {
      errors.push(ref.reason);
    }
    for (const unreach of input.routing.unreachableRules) {
      warnings.push(`Routing rule #${unreach.order} may be unreachable: ${unreach.reason}`);
    }
  }

  if (input.happRouting?.detected) {
    for (const err of input.happRouting.validationErrors) {
      errors.push(`Happ routing profile error: ${err}`);
    }
  }

  const summary =
    primaryLevel === 'full_xray_json'
      ? 'Full client Xray JSON configuration detected.'
      : primaryLevel === 'reconstructed_config'
        ? 'Reconstructed Xray outbounds from URI subscription (no native routing/DNS/balancers present).'
        : primaryLevel === 'app_routing_profile'
          ? 'Happ application routing profile detected (kept separate from native Xray routing).'
          : primaryLevel === 'remnawave_admin_template'
            ? 'Remnawave administrative Xray JSON template detected.'
            : 'Raw/decoded subscription payload inspected.';

  const completeness: CompletenessClassification = {
    presentLevels,
    primaryLevel,
    isReconstructed: input.isReconstructed,
    hasFullXrayConfig,
    hasHappRoutingProfile,
    remnawaveAdminTemplateAvailable,
    remnawaveAdminTemplateNote,
    summary,
  };

  return {
    valid: errors.length === 0,
    completeness,
    errors,
    warnings,
  };
}
