import { encryptLinkDeterministic } from '@incy/link-encoder';

export const SYNTHETIC_SUB_URL = 'https://example.invalid/sub/synthetic-token-12345';

export const SYNTHETIC_INCY_LINK = encryptLinkDeterministic(SYNTHETIC_SUB_URL, {
  name: 'Synthetic Provider',
  iv: new Uint8Array(12).fill(7),
});

export const SYNTHETIC_HAPP_PROFILE = {
  Name: 'Synthetic Happ Profile',
  GlobalProxy: 'true',
  RouteOrder: 'block-proxy-direct',
  DomainStrategy: 'IPIfNonMatch',
  FakeDNS: 'false',
  RemoteDNSType: 'DoH',
  RemoteDNSDomain: 'https://dns.example.invalid/dns-query',
  DirectSites: ['geosite:private', 'example.local'],
  DirectIp: ['geoip:private'],
  ProxySites: ['geosite:category-dev'],
  BlockSites: ['geosite:category-ads-all'],
  DnsHosts: {
    'app.example.invalid': '198.51.100.10',
  },
  ExperimentalHappField: 'keep-me',
};

export const SYNTHETIC_HAPP_LINK = `happ://routing/add/${Buffer.from(
  JSON.stringify(SYNTHETIC_HAPP_PROFILE),
  'utf8',
).toString('base64')}`;

export const SYNTHETIC_URI_LIST = [
  '#profile-title: Synthetic URI List',
  '#hide-settings: 1',
  'vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?type=ws&security=tls&sni=cdn.example.invalid&path=%2Fws#Synthetic-VLESS',
  `vmess://${Buffer.from(
    JSON.stringify({
      v: '2',
      ps: 'Synthetic-VMess',
      add: '198.51.100.2',
      port: 443,
      id: '22222222-3333-4444-5555-666666666666',
      aid: 0,
      net: 'grpc',
      tls: 'tls',
      sni: 'grpc.example.invalid',
      path: 'grpcService',
    }),
    'utf8',
  ).toString('base64')}`,
  'trojan://synthetic-trojan-pass@198.51.100.3:443?security=tls&sni=trojan.example.invalid#Synthetic-Trojan',
  `ss://${Buffer.from('aes-256-gcm:synthetic-ss-pass', 'utf8').toString('base64')}@198.51.100.4:8388#Synthetic-SS`,
  'hysteria2://synthetic-hy2-pass@198.51.100.5:8443?sni=hy2.example.invalid#Synthetic-HY2',
].join('\n');

export const SYNTHETIC_BASE64_SUB = Buffer.from(SYNTHETIC_URI_LIST, 'utf8').toString('base64');

export const SYNTHETIC_FULL_XRAY_JSON = {
  log: { loglevel: 'warning' },
  dns: {
    servers: [
      '1.1.1.1',
      {
        address: 'https://dns.example.invalid/dns-query',
        domains: ['geosite:category-dev'],
        expectIPs: ['geoip:us'],
      },
    ],
  },
  inbounds: [
    {
      tag: 'socks-in',
      protocol: 'socks',
      listen: '127.0.0.1',
      port: 10808,
      settings: { auth: 'noauth', udp: true },
      sniffing: { enabled: true, destOverride: ['http', 'tls'] },
    },
  ],
  outbounds: [
    {
      tag: 'proxy-eu-1',
      protocol: 'vless',
      settings: {
        vnext: [
          {
            address: '198.51.100.10',
            port: 443,
            users: [{ id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', encryption: 'none' }],
          },
        ],
      },
      streamSettings: {
        network: 'tcp',
        security: 'reality',
        realitySettings: {
          serverName: 'reality.example.invalid',
          fingerprint: 'chrome',
          publicKey: 'synthetic-public-key-value',
          shortId: 'abcd1234',
        },
        sockopt: { tcpFastOpen: true },
      },
      mux: { enabled: false },
    },
    {
      tag: 'proxy-chain-hop',
      protocol: 'vless',
      settings: {
        vnext: [
          {
            address: '198.51.100.11',
            port: 443,
            users: [{ id: 'bbbbbbbb-cccc-dddd-eeee-ffffffffffff', encryption: 'none' }],
          },
        ],
      },
      proxySettings: { tag: 'proxy-eu-1' },
    },
    { tag: 'direct', protocol: 'freedom' },
    { tag: 'block', protocol: 'blackhole' },
    { tag: 'dns-out', protocol: 'dns' },
  ],
  routing: {
    domainStrategy: 'IPIfNonMatch',
    balancers: [
      {
        tag: 'eu-balancer',
        selector: ['proxy-eu-'],
        strategy: { type: 'leastPing' },
      },
    ],
    rules: [
      {
        type: 'field',
        inboundTag: ['socks-in'],
        port: '53',
        outboundTag: 'dns-out',
      },
      {
        type: 'field',
        domain: ['geosite:category-ads-all'],
        outboundTag: 'block',
      },
      {
        type: 'field',
        ip: ['geoip:private'],
        outboundTag: 'direct',
      },
      {
        type: 'field',
        domain: ['geosite:category-dev'],
        balancerTag: 'eu-balancer',
      },
      {
        type: 'field',
        outboundTag: 'proxy-eu-1',
      },
    ],
  },
  observatory: { subjectSelector: ['proxy-'], probeInterval: '1m' },
  burstObservatory: { subjectSelector: ['proxy-'] },
  policy: { levels: { '0': { handshake: 4 } } },
  stats: {},
  api: { tag: 'api', services: ['StatsService'] },
  transport: { tcpSettings: {} },
  xExperimentalCustomFlag: { enabled: true },
};

export const SYNTHETIC_XRAY_ARRAY = [
  SYNTHETIC_FULL_XRAY_JSON,
  {
    ...SYNTHETIC_FULL_XRAY_JSON,
    remarks: 'Second Config in Array',
  },
];

export const SYNTHETIC_REMNAWAVE_JSON = {
  remnawave: {
    addVirtualHostAsOutbound: true,
    injectHosts: [{ tagPrefix: 'node-', selector: { type: 'tags', values: ['eu'] } }],
  },
  ...SYNTHETIC_FULL_XRAY_JSON,
};

export const SYNTHETIC_HEADERS: Record<string, string> = {
  'content-type': 'application/json; charset=utf-8',
  'hide-settings': '1',
  providerid: 'prov-synthetic-01',
  routing: SYNTHETIC_HAPP_LINK,
  'routing-enable': 'true',
  'excluded-routes': '10.0.0.0/8, 192.168.0.0/16',
  'subscription-userinfo': 'upload=1048576; download=2097152; total=1073741824; expire=1893456000',
  'profile-title': `base64:${Buffer.from('Synthetic Profile Title', 'utf8').toString('base64')}`,
  'profile-update-interval': '12',
  'x-hwid-active': 'true',
  'x-hwid-not-supported': 'false',
  'x-hwid-max-devices-reached': 'false',
  'x-custom-unknown-header': 'preserved-value',
};
