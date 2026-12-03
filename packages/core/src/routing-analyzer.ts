import type {
  AnalyzedBalancer,
  AnalyzedRoutingRule,
  OutboundChain,
  RoutingAnalysisResult,
  RoutingGraphEdge,
  RoutingGraphNode,
  XrayAnalysisResult,
} from './types.js';

function toStringArray(val: unknown): string[] {
  if (Array.isArray(val)) return val.map(String);
  if (typeof val === 'string' && val.trim()) return [val.trim()];
  if (typeof val === 'number') return [String(val)];
  return [];
}

function classifyOutboundAction(
  outboundTag: string | undefined,
  outboundProtocolByTag: Map<string, string>,
): AnalyzedRoutingRule['actionCategory'] {
  if (!outboundTag) return 'unknown';
  const proto = outboundProtocolByTag.get(outboundTag)?.toLowerCase();
  if (proto === 'blackhole') return 'block';
  if (proto === 'freedom') return 'direct';
  if (proto === 'dns') return 'dns';
  if (proto) return 'proxy';

  const lower = outboundTag.toLowerCase();
  if (lower.includes('block') || lower.includes('reject')) return 'block';
  if (lower.includes('direct')) return 'direct';
  if (lower.includes('dns')) return 'dns';
  return 'proxy';
}

function isRuleCatchAll(rule: Record<string, unknown>): boolean {
  const hasDomain = Array.isArray(rule.domain) && rule.domain.length > 0;
  const hasIp = Array.isArray(rule.ip) && rule.ip.length > 0;
  const hasPort = rule.port !== undefined && rule.port !== '';
  const hasSourcePort = rule.sourcePort !== undefined && rule.sourcePort !== '';
  const hasSource = Array.isArray(rule.source) && rule.source.length > 0;
  const hasProtocol = Array.isArray(rule.protocol) && rule.protocol.length > 0;
  const hasAttrs = typeof rule.attrs === 'string' && rule.attrs.length > 0;
  const hasInbound = Array.isArray(rule.inboundTag) && rule.inboundTag.length > 0;
  const hasNetwork = typeof rule.network === 'string' && rule.network.length > 0 && rule.network !== 'tcp,udp';

  return (
    !hasDomain &&
    !hasIp &&
    !hasPort &&
    !hasSourcePort &&
    !hasSource &&
    !hasProtocol &&
    !hasAttrs &&
    !hasInbound &&
    !hasNetwork
  );
}

/**
 * Analyzes Xray routing rules, balancers, outbound chains, missing tags, unreachable rules,
 * and constructs a relationship graph for visualization.
 */
export function analyzeXrayRouting(xray: XrayAnalysisResult): RoutingAnalysisResult {
  const routing = (xray.rawJson.routing ?? {}) as Record<string, unknown>;
  const rawRules = Array.isArray(routing.rules) ? (routing.rules as Record<string, unknown>[]) : [];
  const rawBalancers = Array.isArray(routing.balancers)
    ? (routing.balancers as Record<string, unknown>[])
    : [];

  const inboundTagsSet = new Set(xray.inbounds.map((i) => i.tag));
  const outboundTagsSet = new Set(xray.outbounds.map((o) => o.tag));
  const outboundProtocolByTag = new Map(xray.outbounds.map((o) => [o.tag, o.protocol]));

  const balancers: AnalyzedBalancer[] = rawBalancers.map((b, idx) => {
    const tag = typeof b.tag === 'string' ? b.tag : `balancer-${idx}`;
    const selector = toStringArray(b.selector);
    const strategyObj = (b.strategy ?? {}) as Record<string, unknown>;
    const strategyType = typeof strategyObj.type === 'string' ? strategyObj.type : 'random';
    const fallbackTag = typeof b.fallbackTag === 'string' ? b.fallbackTag : undefined;

    const matchedOutbounds = xray.outbounds
      .map((o) => o.tag)
      .filter((obTag) => selector.some((prefix) => obTag.startsWith(prefix)));

    return {
      tag,
      selector,
      matchedOutbounds,
      strategyType,
      fallbackTag,
      raw: b,
    };
  });

  const balancerTagsSet = new Set(balancers.map((b) => b.tag));
  const missingTagsSet = new Set<string>();
  const brokenReferences: RoutingAnalysisResult['brokenReferences'] = [];
  const unreachableRules: RoutingAnalysisResult['unreachableRules'] = [];

  let seenCatchAllAt: number | undefined;
  let blockRulesCount = 0;
  let directRulesCount = 0;
  let dnsRulesCount = 0;
  let proxyRulesCount = 0;

  const rules: AnalyzedRoutingRule[] = rawRules.map((r, idx) => {
    const order = idx + 1;
    const allDomains = toStringArray(r.domain);
    const allIps = toStringArray(r.ip);
    const geosite = allDomains.filter((d) => d.startsWith('geosite:'));
    const domains = allDomains.filter((d) => !d.startsWith('geosite:'));
    const geoip = allIps.filter((ip) => ip.startsWith('geoip:'));
    const ips = allIps.filter((ip) => !ip.startsWith('geoip:'));
    const ports = toStringArray(r.port);
    const sourcePorts = toStringArray(r.sourcePort);
    const protocols = toStringArray(r.protocol);
    const inboundTags = toStringArray(r.inboundTag);
    const outboundTag = typeof r.outboundTag === 'string' ? r.outboundTag : undefined;
    const balancerTag = typeof r.balancerTag === 'string' ? r.balancerTag : undefined;

    const missingReferences: string[] = [];
    for (const ibTag of inboundTags) {
      if (!inboundTagsSet.has(ibTag)) {
        missingTagsSet.add(ibTag);
        missingReferences.push(`inbound:${ibTag}`);
        brokenReferences.push({
          source: `rule #${order}`,
          target: ibTag,
          reason: `Referenced inboundTag "${ibTag}" does not exist in inbounds.`,
        });
      }
    }

    let targetKind: AnalyzedRoutingRule['targetKind'] = 'missing';
    if (outboundTag) {
      targetKind = 'outbound';
      if (!outboundTagsSet.has(outboundTag)) {
        missingTagsSet.add(outboundTag);
        missingReferences.push(`outbound:${outboundTag}`);
        brokenReferences.push({
          source: `rule #${order}`,
          target: outboundTag,
          reason: `Referenced outboundTag "${outboundTag}" does not exist in outbounds.`,
        });
      }
    } else if (balancerTag) {
      targetKind = 'balancer';
      if (!balancerTagsSet.has(balancerTag)) {
        missingTagsSet.add(balancerTag);
        missingReferences.push(`balancer:${balancerTag}`);
        brokenReferences.push({
          source: `rule #${order}`,
          target: balancerTag,
          reason: `Referenced balancerTag "${balancerTag}" does not exist in routing.balancers.`,
        });
      }
    } else {
      brokenReferences.push({
        source: `rule #${order}`,
        target: '(none)',
        reason: `Rule #${order} has neither outboundTag nor balancerTag.`,
      });
    }

    const actionCategory: AnalyzedRoutingRule['actionCategory'] = outboundTag
      ? classifyOutboundAction(outboundTag, outboundProtocolByTag)
      : balancerTag
        ? 'proxy'
        : 'unknown';

    if (actionCategory === 'block') blockRulesCount++;
    else if (actionCategory === 'direct') directRulesCount++;
    else if (actionCategory === 'dns') dnsRulesCount++;
    else if (actionCategory === 'proxy') proxyRulesCount++;

    const catchAll = isRuleCatchAll(r);
    let unreachableReason: string | undefined;
    if (seenCatchAllAt !== undefined) {
      unreachableReason = `Preceded by catch-all rule #${seenCatchAllAt}.`;
      unreachableRules.push({ order, reason: unreachableReason });
    }
    if (catchAll && seenCatchAllAt === undefined) {
      seenCatchAllAt = order;
    }

    return {
      order,
      ruleTag: typeof r.ruleTag === 'string' ? r.ruleTag : undefined,
      type: typeof r.type === 'string' ? r.type : 'field',
      domains,
      ips,
      geoip,
      geosite,
      ports,
      sourcePorts,
      network: typeof r.network === 'string' ? r.network : undefined,
      protocols,
      inboundTags,
      outboundTag,
      balancerTag,
      targetKind,
      actionCategory,
      isCatchAll: catchAll,
      unreachableReason,
      missingReferences,
      raw: r,
    };
  });

  // Check balancer matched outbounds & fallbackTag
  for (const bal of balancers) {
    if (bal.matchedOutbounds.length === 0) {
      brokenReferences.push({
        source: `balancer:${bal.tag}`,
        target: bal.selector.join(', ') || '(empty selector)',
        reason: `Balancer "${bal.tag}" selector matched 0 outbounds.`,
      });
    }
    if (bal.fallbackTag && !outboundTagsSet.has(bal.fallbackTag)) {
      missingTagsSet.add(bal.fallbackTag);
      brokenReferences.push({
        source: `balancer:${bal.tag}`,
        target: bal.fallbackTag,
        reason: `Balancer fallbackTag "${bal.fallbackTag}" does not exist in outbounds.`,
      });
    }
  }

  // Build outbound chains (proxySettings.tag)
  const outboundByTag = new Map(xray.outbounds.map((o) => [o.tag, o]));
  const outboundChains: OutboundChain[] = [];
  for (const ob of xray.outbounds) {
    if (!ob.proxySettingsTag) continue;
    const hops = [ob.tag];
    const visited = new Set<string>([ob.tag]);
    const missingTargets: string[] = [];
    let hasCycle = false;
    let currentTag: string | undefined = ob.proxySettingsTag;

    while (currentTag) {
      if (visited.has(currentTag)) {
        hops.push(currentTag);
        hasCycle = true;
        brokenReferences.push({
          source: `outbound:${ob.tag}`,
          target: currentTag,
          reason: `Cycle detected in proxySettings chain starting at "${ob.tag}".`,
        });
        break;
      }
      hops.push(currentTag);
      visited.add(currentTag);
      const nextOb = outboundByTag.get(currentTag);
      if (!nextOb) {
        missingTargets.push(currentTag);
        missingTagsSet.add(currentTag);
        brokenReferences.push({
          source: `outbound:${ob.tag}`,
          target: currentTag,
          reason: `proxySettings.tag "${currentTag}" does not exist in outbounds.`,
        });
        break;
      }
      currentTag = nextOb.proxySettingsTag;
    }

    outboundChains.push({
      startTag: ob.tag,
      hops,
      hasCycle,
      missingTargets,
    });
  }

  // Build visualization graph
  const nodes: RoutingGraphNode[] = [];
  const edges: RoutingGraphEdge[] = [];
  const addedMissingNodes = new Set<string>();

  const ensureMissingNode = (tag: string): string => {
    const id = `missing:${tag}`;
    if (!addedMissingNodes.has(id)) {
      addedMissingNodes.add(id);
      nodes.push({
        id,
        kind: 'missing',
        label: tag,
        subtitle: 'Missing tag',
      });
    }
    return id;
  };

  for (const ib of xray.inbounds) {
    nodes.push({
      id: `inbound:${ib.tag}`,
      kind: 'inbound',
      label: ib.tag,
      subtitle: `${ib.protocol}${ib.port ? `:${ib.port}` : ''}`,
    });
  }

  for (const ob of xray.outbounds) {
    nodes.push({
      id: `outbound:${ob.tag}`,
      kind: ob.protocol === 'dns' ? 'dns' : 'outbound',
      label: ob.tag,
      subtitle: `${ob.protocol}${ob.address ? ` (${ob.address})` : ''}`,
    });
  }

  for (const bal of balancers) {
    nodes.push({
      id: `balancer:${bal.tag}`,
      kind: 'balancer',
      label: bal.tag,
      subtitle: `${bal.strategyType} (${bal.matchedOutbounds.length} outbounds)`,
    });
    for (const obTag of bal.matchedOutbounds) {
      edges.push({
        id: `bal-${bal.tag}->${obTag}`,
        source: `balancer:${bal.tag}`,
        target: `outbound:${obTag}`,
        label: bal.strategyType,
        kind: 'balancer-to-outbound',
      });
    }
  }

  for (const rule of rules) {
    const ruleId = `rule:${rule.order}`;
    const summaryParts = [
      rule.geosite.length ? `geosite(${rule.geosite.length})` : '',
      rule.domains.length ? `domain(${rule.domains.length})` : '',
      rule.geoip.length ? `geoip(${rule.geoip.length})` : '',
      rule.ips.length ? `ip(${rule.ips.length})` : '',
      rule.ports.length ? `port(${rule.ports.join(',')})` : '',
      rule.isCatchAll ? 'catch-all' : '',
    ].filter(Boolean);

    nodes.push({
      id: ruleId,
      kind: 'rule',
      label: rule.ruleTag || `Rule #${rule.order}`,
      subtitle: summaryParts.join(' · ') || rule.actionCategory,
      meta: { order: rule.order, actionCategory: rule.actionCategory },
    });

    const sourceInbounds =
      rule.inboundTags.length > 0 ? rule.inboundTags : xray.inbounds.map((i) => i.tag);

    for (const ibTag of sourceInbounds) {
      const targetExists = inboundTagsSet.has(ibTag);
      const ibNodeId = targetExists ? `inbound:${ibTag}` : ensureMissingNode(ibTag);
      edges.push({
        id: `${ibNodeId}->${ruleId}`,
        source: ibNodeId,
        target: ruleId,
        kind: targetExists ? 'inbound-to-rule' : 'missing',
      });
    }

    if (rule.outboundTag) {
      const exists = outboundTagsSet.has(rule.outboundTag);
      const targetId = exists
        ? `outbound:${rule.outboundTag}`
        : ensureMissingNode(rule.outboundTag);
      edges.push({
        id: `${ruleId}->${targetId}`,
        source: ruleId,
        target: targetId,
        label: rule.actionCategory,
        kind: exists ? 'rule-to-outbound' : 'missing',
      });
    } else if (rule.balancerTag) {
      const exists = balancerTagsSet.has(rule.balancerTag);
      const targetId = exists
        ? `balancer:${rule.balancerTag}`
        : ensureMissingNode(rule.balancerTag);
      edges.push({
        id: `${ruleId}->${targetId}`,
        source: ruleId,
        target: targetId,
        label: 'balance',
        kind: exists ? 'rule-to-balancer' : 'missing',
      });
    }
  }

  for (const chain of outboundChains) {
    for (let i = 0; i < chain.hops.length - 1; i++) {
      const from = chain.hops[i];
      const to = chain.hops[i + 1];
      const toExists = outboundTagsSet.has(to);
      const targetId = toExists ? `outbound:${to}` : ensureMissingNode(to);
      edges.push({
        id: `chain-${from}->${to}-${i}`,
        source: `outbound:${from}`,
        target: targetId,
        label: 'proxySettings',
        kind: toExists ? 'outbound-chain' : 'missing',
      });
    }
  }

  return {
    domainStrategy: typeof routing.domainStrategy === 'string' ? routing.domainStrategy : undefined,
    domainMatcher: typeof routing.domainMatcher === 'string' ? routing.domainMatcher : undefined,
    rules,
    balancers,
    outboundChains,
    blockRulesCount,
    directRulesCount,
    dnsRulesCount,
    proxyRulesCount,
    missingTags: Array.from(missingTagsSet),
    unreachableRules,
    brokenReferences,
    graph: { nodes, edges },
  };
}
