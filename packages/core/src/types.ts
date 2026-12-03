export type CompletenessLevel =
  | 'raw_server_response'
  | 'decoded_subscription'
  | 'uri_list'
  | 'full_xray_json'
  | 'app_routing_profile'
  | 'reconstructed_config'
  | 'remnawave_admin_template';

export type DetectedFormat =
  | 'incy-link'
  | 'happ-routing-link'
  | 'http-url'
  | 'xray-json'
  | 'xray-json-array'
  | 'remnawave-json'
  | 'base64-subscription'
  | 'uri-list'
  | 'raw-text'
  | 'unknown';

export type DiagnosticSeverity = 'info' | 'warning' | 'error';

export interface DiagnosticItem {
  id: string;
  severity: DiagnosticSeverity;
  category:
    | 'link'
    | 'fetch'
    | 'headers'
    | 'hwid'
    | 'ui-restriction'
    | 'format'
    | 'uri'
    | 'xray'
    | 'routing'
    | 'happ'
    | 'completeness'
    | 'security';
  title: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface LinkDecodeResult {
  originalInput: string;
  kind: 'incy' | 'happ-routing' | 'http-url' | 'raw-payload';
  decodedUrl?: string;
  incyMeta?: {
    name?: string;
    version?: number;
  };
  happProfileRaw?: string;
  warnings: string[];
  error?: string;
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

export interface HwidDiagnostics {
  active: boolean;
  notSupported: boolean;
  maxDevicesReached: boolean;
  summary: string;
}

export interface ClientUiRestrictions {
  hideSettings: boolean;
  hideSettingsRaw?: string;
  routingEnabled?: boolean;
  routingEnabledRaw?: string;
  providerId?: string;
  excludedRoutes?: string;
  routingLink?: string;
  note: string;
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
  hwid: HwidDiagnostics;
  uiRestrictions: ClientUiRestrictions;
}

export interface SubscriptionFetchOptions {
  url: string;
  userAgent?: string;
  hwid?: string;
  deviceOs?: string;
  extraHeaders?: Record<string, string>;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
}

export interface RedirectHop {
  from: string;
  to: string;
  status: number;
}

export interface SubscriptionFetchResult {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  statusText: string;
  ok: boolean;
  redirects: RedirectHop[];
  headers: Record<string, string>;
  rawBody: string;
  byteLength: number;
  elapsedMs: number;
  error?: string;
}

export type ProxyProtocol = 'vless' | 'vmess' | 'trojan' | 'shadowsocks' | 'hysteria2';

export interface ParsedProxyUri {
  id: string;
  protocol: ProxyProtocol;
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

export interface XrayOutboundSummary {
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
}

export interface XrayInboundSummary {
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
}

export interface XrayAnalysisResult {
  isArrayConfig: boolean;
  configCount: number;
  activeConfigIndex: number;
  allConfigs: Record<string, unknown>[];
  rootUnknownFields: string[];
  remnawaveBlockPresent: boolean;
  sections: {
    log: XraySectionSummary;
    dns: XraySectionSummary;
    inbounds: XraySectionSummary;
    outbounds: XraySectionSummary;
    routing: XraySectionSummary;
    routingRules: XraySectionSummary;
    routingBalancers: XraySectionSummary;
    observatory: XraySectionSummary;
    burstObservatory: XraySectionSummary;
    policy: XraySectionSummary;
    stats: XraySectionSummary;
    api: XraySectionSummary;
    transport: XraySectionSummary;
    streamSettings: XraySectionSummary;
    proxySettings: XraySectionSummary;
    sockopt: XraySectionSummary;
    sniffing: XraySectionSummary;
    mux: XraySectionSummary;
  };
  inbounds: XrayInboundSummary[];
  outbounds: XrayOutboundSummary[];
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

export interface AnalyzedRoutingRule {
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
}

export interface AnalyzedBalancer {
  tag: string;
  selector: string[];
  matchedOutbounds: string[];
  strategyType: string;
  fallbackTag?: string;
  raw: Record<string, unknown>;
}

export interface OutboundChain {
  startTag: string;
  hops: string[];
  hasCycle: boolean;
  missingTargets: string[];
}

export interface RoutingGraphNode {
  id: string;
  kind: 'inbound' | 'rule' | 'balancer' | 'outbound' | 'dns' | 'missing';
  label: string;
  subtitle?: string;
  meta?: Record<string, unknown>;
}

export interface RoutingGraphEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  kind: 'inbound-to-rule' | 'rule-to-outbound' | 'rule-to-balancer' | 'balancer-to-outbound' | 'outbound-chain' | 'missing';
}

export interface RoutingAnalysisResult {
  domainStrategy?: string;
  domainMatcher?: string;
  rules: AnalyzedRoutingRule[];
  balancers: AnalyzedBalancer[];
  outboundChains: OutboundChain[];
  blockRulesCount: number;
  directRulesCount: number;
  dnsRulesCount: number;
  proxyRulesCount: number;
  missingTags: string[];
  unreachableRules: Array<{ order: number; reason: string }>;
  brokenReferences: Array<{ source: string; target: string; reason: string }>;
  graph: {
    nodes: RoutingGraphNode[];
    edges: RoutingGraphEdge[];
  };
}

export interface HappRoutingProfile {
  Name?: string;
  GlobalProxy?: string | boolean;
  RouteOrder?: string;
  DomainStrategy?: string;
  FakeDNS?: string | boolean;
  UseChunkFiles?: string | boolean;
  RemoteDNSType?: string;
  RemoteDNSDomain?: string;
  RemoteDNSIP?: string;
  DomesticDNSType?: string;
  DomesticDNSDomain?: string;
  DomesticDNSIP?: string;
  Geoipurl?: string;
  Geositeurl?: string;
  DnsHosts?: Record<string, string>;
  DirectSites?: string[];
  DirectIp?: string[];
  ProxySites?: string[];
  ProxyIp?: string[];
  BlockSites?: string[];
  BlockIp?: string[];
  [key: string]: unknown;
}

export interface HappRoutingParseResult {
  detected: boolean;
  source: 'link' | 'header' | 'inline-body';
  variant?: 'add' | 'onadd' | 'other';
  rawLink: string;
  decodedJsonString?: string;
  profile?: HappRoutingProfile;
  readableRules: Array<{
    action: 'direct' | 'proxy' | 'block' | 'dns';
    kind: 'site' | 'ip' | 'dns-host';
    entries: string[];
  }>;
  validationErrors: string[];
  unknownFields: string[];
}

export interface CompletenessClassification {
  presentLevels: CompletenessLevel[];
  primaryLevel: CompletenessLevel;
  isReconstructed: boolean;
  hasFullXrayConfig: boolean;
  hasHappRoutingProfile: boolean;
  remnawaveAdminTemplateAvailable: boolean;
  remnawaveAdminTemplateNote: string;
  summary: string;
}

export interface FormatDetectionResult {
  format: DetectedFormat;
  confidence: 'high' | 'medium' | 'low';
  isBase64Wrapped: boolean;
  decodedText?: string;
  reasons: string[];
}

export interface ConfigValidationResult {
  valid: boolean;
  completeness: CompletenessClassification;
  errors: string[];
  warnings: string[];
}

export interface ExportOptions {
  maskSensitive: boolean;
}

export interface ExportFiles {
  'subscription_raw.txt': string;
  'headers.json': string;
  'subscription_decoded.json': string;
  'xray.json': string;
  'routing.json': string;
  'outbounds.json': string;
  'dns.json': string;
  'diagnostics.json': string;
}

export interface InspectionResult {
  id: string;
  inspectedAt: string;
  inputType: 'url' | 'incy' | 'happ-routing' | 'text' | 'file';
  linkDecode?: LinkDecodeResult;
  fetch?: SubscriptionFetchResult;
  headers: ParsedHeadersResult;
  format: FormatDetectionResult;
  rawContent: string;
  decodedContent: string;
  parsedUris: ParsedProxyUri[];
  xray?: XrayAnalysisResult;
  routing?: RoutingAnalysisResult;
  happRouting?: HappRoutingParseResult;
  validation: ConfigValidationResult;
  diagnostics: DiagnosticItem[];
}
