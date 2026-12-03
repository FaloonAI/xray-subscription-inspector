export type CompletenessLevel =
  | 'raw_server_response'
  | 'decoded_subscription'
  | 'uri_list'
  | 'full_xray_json'
  | 'app_routing_profile'
  | 'reconstructed_config'
  | 'remnawave_admin_template';

export interface DiagnosticItem {
  id: string;
  severity: 'info' | 'warning' | 'error';
  category: string;
  title: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface SubscriptionUserInfo {
  upload?: number;
  download?: number;
  used?: number;
  total?: number;
  remaining?: number;
  expire?: number;
  expireIso?: string;
  raw: string;
}

export interface ParsedHeadersResult {
  rawHeaders: Record<string, string>;
  knownHeaders: {
    hideSettings?: string;
    providerId?: string;
    routing?: string;
    routingEnable?: string;
    excludedRoutes?: string;
    subscriptionUserinfo?: string;
    profileTitle?: string;
    profileUpdateInterval?: string;
    contentType?: string;
    xHwidActive?: string;
    xHwidNotSupported?: string;
    xHwidMaxDevicesReached?: string;
  };
  unknownHeaders: Record<string, string>;
  inlineMetadata: Record<string, string>;
  userInfo?: SubscriptionUserInfo;
  profileTitleDecoded?: string;
  profileUpdateIntervalHours?: number;
  hwid: {
    active: boolean;
    notSupported: boolean;
    maxDevicesReached: boolean;
    summary: string;
  };
  uiRestrictions: {
    hideSettings: boolean;
    hideSettingsRaw?: string;
    routingEnabled?: boolean;
    routingEnabledRaw?: string;
    providerId?: string;
    excludedRoutes?: string;
    routingLink?: string;
    note: string;
  };
}

export interface ParsedProxyUri {
  id: string;
  protocol: string;
  rawUri: string;
  name: string;
  server: string;
  port: number;
  credentials: {
    uuid?: string;
    password?: string;
    method?: string;
    flow?: string;
  };
  transport: {
    network?: string;
    security?: string;
    sni?: string;
    alpn?: string[];
    fingerprint?: string;
    path?: string;
    host?: string;
    serviceName?: string;
    publicKey?: string;
    shortId?: string;
    spiderX?: string;
    allowInsecure?: boolean;
  };
  extraParams: Record<string, string>;
  xrayOutbound: Record<string, unknown>;
  warnings: string[];
}

export interface XraySectionSummary {
  present: boolean;
  data: unknown;
  itemCount?: number;
  unknownFields: string[];
}

export interface XrayAnalysisResult {
  isArrayConfig: boolean;
  configCount: number;
  activeConfigIndex: number;
  allConfigs: Record<string, unknown>[];
  rootUnknownFields: string[];
  remnawaveBlockPresent: boolean;
  sections: Record<string, XraySectionSummary>;
  inbounds: Array<{
    index: number;
    tag: string;
    protocol: string;
    listen?: string;
    port?: number | string;
    hasSniffing: boolean;
    sniffingEnabled?: boolean;
    hasStreamSettings: boolean;
    unknownFields: string[];
    raw: Record<string, unknown>;
  }>;
  outbounds: Array<{
    index: number;
    tag: string;
    protocol: string;
    address?: string;
    port?: number;
    network?: string;
    security?: string;
    hasStreamSettings: boolean;
    hasProxySettings: boolean;
    proxySettingsTag?: string;
    hasSockopt: boolean;
    hasMux: boolean;
    unknownFields: string[];
    raw: Record<string, unknown>;
  }>;
  dnsServers: Array<{
    index: number;
    address: string;
    port?: number;
    domains?: string[];
    expectIPs?: string[];
    skipFallback?: boolean;
    raw: unknown;
  }>;
  rawJson: Record<string, unknown>;
}

export interface RoutingAnalysisResult {
  domainStrategy?: string;
  domainMatcher?: string;
  rules: Array<{
    order: number;
    ruleTag?: string;
    type: string;
    domains: string[];
    ips: string[];
    geoip: string[];
    geosite: string[];
    ports: string[];
    sourcePorts: string[];
    network?: string;
    protocols: string[];
    inboundTags: string[];
    outboundTag?: string;
    balancerTag?: string;
    targetKind: 'outbound' | 'balancer' | 'missing';
    actionCategory: 'proxy' | 'direct' | 'block' | 'dns' | 'unknown';
    isCatchAll: boolean;
    unreachableReason?: string;
    missingReferences: string[];
    raw: Record<string, unknown>;
  }>;
  balancers: Array<{
    tag: string;
    selector: string[];
    matchedOutbounds: string[];
    strategyType: string;
    fallbackTag?: string;
    raw: Record<string, unknown>;
  }>;
  outboundChains: Array<{
    startTag: string;
    hops: string[];
    hasCycle: boolean;
    missingTargets: string[];
  }>;
  blockRulesCount: number;
  directRulesCount: number;
  dnsRulesCount: number;
  proxyRulesCount: number;
  missingTags: string[];
  unreachableRules: Array<{ order: number; reason: string }>;
  brokenReferences: Array<{ source: string; target: string; reason: string }>;
  graph: {
    nodes: Array<{
      id: string;
      kind: 'inbound' | 'rule' | 'balancer' | 'outbound' | 'dns' | 'missing';
      label: string;
      subtitle?: string;
      meta?: Record<string, unknown>;
    }>;
    edges: Array<{
      id: string;
      source: string;
      target: string;
      label?: string;
      kind: string;
    }>;
  };
}

export interface HappRoutingParseResult {
  detected: boolean;
  source: string;
  variant?: string;
  rawLink: string;
  decodedJsonString?: string;
  profile?: Record<string, unknown>;
  readableRules: Array<{
    action: 'direct' | 'proxy' | 'block' | 'dns';
    kind: 'site' | 'ip' | 'dns-host';
    entries: string[];
  }>;
  validationErrors: string[];
  unknownFields: string[];
}

export interface InspectionResult {
  id: string;
  inspectedAt: string;
  inputType: string;
  linkDecode?: {
    originalInput: string;
    kind: string;
    decodedUrl?: string;
    incyMeta?: { name?: string; version?: number };
    happProfileRaw?: string;
    warnings: string[];
    error?: string;
  };
  fetch?: {
    requestedUrl: string;
    finalUrl: string;
    status: number;
    statusText: string;
    ok: boolean;
    redirects: Array<{ from: string; to: string; status: number }>;
    headers: Record<string, string>;
    rawBody: string;
    byteLength: number;
    elapsedMs: number;
    error?: string;
  };
  headers: ParsedHeadersResult;
  format: {
    format: string;
    confidence: string;
    isBase64Wrapped: boolean;
    decodedText?: string;
    reasons: string[];
  };
  rawContent: string;
  decodedContent: string;
  parsedUris: ParsedProxyUri[];
  xray?: XrayAnalysisResult;
  routing?: RoutingAnalysisResult;
  happRouting?: HappRoutingParseResult;
  validation: {
    valid: boolean;
    completeness: {
      presentLevels: CompletenessLevel[];
      primaryLevel: CompletenessLevel;
      isReconstructed: boolean;
      hasFullXrayConfig: boolean;
      hasHappRoutingProfile: boolean;
      remnawaveAdminTemplateAvailable: boolean;
      remnawaveAdminTemplateNote: string;
      summary: string;
    };
    errors: string[];
    warnings: string[];
  };
  diagnostics: DiagnosticItem[];
}

export type ExportFileName =
  | 'subscription_raw.txt'
  | 'headers.json'
  | 'subscription_decoded.json'
  | 'xray.json'
  | 'routing.json'
  | 'outbounds.json'
  | 'dns.json'
  | 'diagnostics.json';

export type ExportFiles = Record<ExportFileName, string>;
