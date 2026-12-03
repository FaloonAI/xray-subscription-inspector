import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Code2,
  Download,
  FileCode2,
  FileText,
  GitCompare,
  Globe,
  Info,
  Layers,
  Lock,
  Moon,
  Network,
  Route,
  Server,
  Shield,
  ShieldAlert,
  Sun,
  Upload,
} from 'lucide-react';
import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { exportInspectionApi, inspectSubscriptionApi } from './api';
import { CompareView } from './components/CompareView';
import { JsonViewer } from './components/JsonViewer';
import { NetworkGraph } from './components/NetworkGraph';
import type { ExportFileName, ExportFiles, InspectionResult } from './types';

type SectionId =
  | 'overview'
  | 'subscription'
  | 'headers'
  | 'raw'
  | 'servers'
  | 'xray'
  | 'routing'
  | 'dns'
  | 'balancers'
  | 'graph'
  | 'diagnostics'
  | 'export'
  | 'compare';

const NAV_ITEMS: Array<{ id: SectionId; label: string; icon: typeof Activity }> = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'subscription', label: 'Subscription', icon: Globe },
  { id: 'headers', label: 'HTTP Headers', icon: FileText },
  { id: 'raw', label: 'Raw Response', icon: Code2 },
  { id: 'servers', label: 'Servers', icon: Server },
  { id: 'xray', label: 'Xray JSON', icon: FileCode2 },
  { id: 'routing', label: 'Routing', icon: Route },
  { id: 'dns', label: 'DNS', icon: Globe },
  { id: 'balancers', label: 'Balancers', icon: Layers },
  { id: 'graph', label: 'Network Graph', icon: Network },
  { id: 'diagnostics', label: 'Diagnostics', icon: ShieldAlert },
  { id: 'export', label: 'Export', icon: Download },
  { id: 'compare', label: 'Compare', icon: GitCompare },
];

const XRAY_SECTION_KEYS = [
  'all',
  'log',
  'dns',
  'inbounds',
  'outbounds',
  'routing',
  'routingRules',
  'routingBalancers',
  'observatory',
  'burstObservatory',
  'policy',
  'stats',
  'api',
  'transport',
  'streamSettings',
  'proxySettings',
  'sockopt',
  'sniffing',
  'mux',
] as const;

function formatBytes(bytes?: number): string {
  if (bytes === undefined) return '—';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  return `${(bytes / 1024 ** idx).toFixed(2)} ${units[idx]}`;
}

export default function App() {
  const [theme, setTheme] = useState<'light' | 'dark'>('dark');
  const [activeSection, setActiveSection] = useState<SectionId>('subscription');

  // Input state
  const [input, setInput] = useState('');
  const [userAgent, setUserAgent] = useState('Happ/1.0');
  const [hwid, setHwid] = useState('');
  const [deviceOs, setDeviceOs] = useState('');
  const [requestHeaders, setRequestHeaders] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Inspection results & history
  const [result, setResult] = useState<InspectionResult | null>(null);
  const [history, setHistory] = useState<InspectionResult[]>([]);
  const [xraySection, setXraySection] = useState<(typeof XRAY_SECTION_KEYS)[number]>('all');

  // Export state
  const [maskSensitive, setMaskSensitive] = useState(true);
  const [exportFiles, setExportFiles] = useState<ExportFiles | null>(null);
  const [activeExportFile, setActiveExportFile] = useState<ExportFileName>('xray.json');

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
  }, [theme]);

  const runInspection = async (overrideInput?: string, inputType?: 'url' | 'incy' | 'happ-routing' | 'text' | 'file', activeConfigIndex?: number) => {
    const target = (overrideInput ?? input).trim();
    if (!target) {
      setError('Please enter a subscription link, URL, Xray JSON, or upload a file.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const extraHeaders = new Map<string, string>();
      if (inputType !== 'file' && inputType !== 'text' && /^(https?:\/\/|incy:\/\/)/i.test(target)) {
        for (const [index, rawLine] of requestHeaders.split(/\r?\n/).entries()) {
          const line = rawLine.trim();
          if (!line || line.startsWith(':')) continue;
          const header = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*)$/.exec(line);
          if (!header) throw new Error(`Invalid request header on line ${index + 1}. Use Name: value.`);
          const [, name, value] = header;
          const key = name.toLowerCase();
          if (extraHeaders.has(key)) throw new Error(`Duplicate request header on line ${index + 1}.`);
          extraHeaders.set(key, value);
        }
      }

      const inspected = await inspectSubscriptionApi({
        input: target,
        inputType,
        userAgent: userAgent.trim() || undefined,
        hwid: hwid.trim() || undefined,
        deviceOs: deviceOs.trim() || undefined,
        extraHeaders: extraHeaders.size ? Object.fromEntries(extraHeaders) : undefined,
        activeConfigIndex,
      });
      setResult(inspected);
      setHistory((prev) => [inspected, ...prev.slice(0, 9)]);
      setExportFiles(null);
      if (activeSection === 'subscription') {
        setActiveSection('overview');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runInspection();
  };

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setInput(text);
    await runInspection(text, 'file');
  };

  const handleGenerateExport = async () => {
    if (!result) return;
    try {
      const files = await exportInspectionApi(result, maskSensitive);
      setExportFiles(files);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const downloadFile = (filename: ExportFileName, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const getXraySectionText = (): string => {
    if (!result?.xray) return '{}';
    if (xraySection === 'all') {
      return JSON.stringify(result.xray.rawJson, null, 2);
    }
    const sec = result.xray.sections[xraySection];
    return JSON.stringify(sec?.present ? sec.data : null, null, 2);
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
      {/* Top Bar */}
      <header className="h-14 border-b border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/80 backdrop-blur px-4 flex items-center justify-between sticky top-0 z-20">
        <div className="flex items-center gap-2.5">
          <Shield className="w-5 h-5 text-indigo-500" />
          <span className="font-semibold tracking-tight text-sm md:text-base">
            Xray Subscription Inspector
          </span>
          {result && (
            <span className="hidden sm:inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium bg-indigo-500/10 text-indigo-600 dark:text-indigo-400">
              {result.validation.completeness.primaryLevel}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            title="Toggle theme"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>
      </header>

      <div className="flex-1 flex flex-col md:flex-row">
        {/* Sidebar */}
        <aside className="w-full md:w-56 border-b md:border-b-0 md:border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/50 p-2 flex md:flex-col gap-1 overflow-x-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveSection(item.id)}
                className={`flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs md:text-sm font-medium whitespace-nowrap transition-colors ${
                  active
                    ? 'bg-indigo-500/10 text-indigo-600 dark:text-indigo-400'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </aside>

        {/* Main Content */}
        <main className="flex-1 p-4 md:p-6 max-w-7xl w-full mx-auto space-y-6">
          {error && (
            <div className="rounded-xl border border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/50 p-4 text-sm text-red-700 dark:text-red-300 flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {/* SUBSCRIPTION INPUT */}
          {activeSection === 'subscription' && (
            <section className="space-y-4">
              <div>
                <h1 className="text-lg font-semibold">Inspect Subscription or Configuration</h1>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Supports <code>incy://crypt1/...</code>, HTTP/HTTPS URLs, Base64, Xray JSON / JSON arrays,{' '}
                  <code>happ://routing/...</code>, VLESS/VMess/Trojan/SS/Hysteria2 URIs, and local TXT/JSON files.
                </p>
              </div>

              <form onSubmit={handleSubmit} className="space-y-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                <div>
                  <label className="block text-xs font-medium text-slate-500 mb-1.5">
                    Subscription Link, URL, or Raw Payload
                  </label>
                  <textarea
                    rows={6}
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    placeholder="Paste incy://crypt1/..., https://..., happ://routing/add/..., Base64, URI list, or Xray JSON..."
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-500 mb-1">
                      User-Agent
                    </label>
                    <input
                      type="text"
                      value={userAgent}
                      onChange={(e) => setUserAgent(e.target.value)}
                      placeholder="Happ/1.0"
                      className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-500 mb-1">
                      Authorized x-hwid (optional)
                    </label>
                    <input
                      type="text"
                      value={hwid}
                      onChange={(e) => setHwid(e.target.value)}
                      placeholder="Your own device HWID"
                      className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-500 mb-1">
                      x-device-os (optional)
                    </label>
                    <input
                      type="text"
                      value={deviceOs}
                      onChange={(e) => setDeviceOs(e.target.value)}
                      placeholder="Windows / macOS / iOS / Android"
                      className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="request-headers" className="block text-xs font-medium text-slate-500 mb-1">
                    Request headers (optional)
                  </label>
                  <textarea
                    id="request-headers"
                    rows={4}
                    value={requestHeaders}
                    onChange={(e) => setRequestHeaders(e.target.value)}
                    placeholder={'User-Agent: NEIX/0.5.7/Windows\nx-device-os: Windows\nx-ver-os: 11'}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3 text-xs font-mono"
                  />
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                    Paste request headers from HTTP Debugger, one Name: value per line. Pasted values override
                    matching fields above. Inspector sets transport headers such as Host and Accept-Encoding.
                    Pasted headers are not forwarded after a redirect to another origin.
                  </p>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                  <label className="inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium cursor-pointer hover:bg-slate-100 dark:hover:bg-slate-800">
                    <Upload className="w-3.5 h-3.5" />
                    <span>Load Local .txt / .json</span>
                    <input
                      type="file"
                      accept=".txt,.json,text/plain,application/json"
                      onChange={handleFileUpload}
                      className="hidden"
                    />
                  </label>

                  <button
                    type="submit"
                    disabled={loading}
                    className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-medium transition-colors"
                  >
                    {loading ? 'Inspecting...' : 'Inspect'}
                  </button>
                </div>
              </form>
            </section>
          )}

          {!result && activeSection !== 'subscription' && activeSection !== 'compare' && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-8 text-center text-sm text-slate-500">
              No inspection loaded yet. Go to <strong>Subscription</strong> to inspect a link, URL, JSON, or local file.
            </div>
          )}

          {/* OVERVIEW */}
          {result && activeSection === 'overview' && (
            <section className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h1 className="text-lg font-semibold">
                    {result.headers.profileTitleDecoded || 'Inspection Overview'}
                  </h1>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Format: <strong>{result.format.format}</strong> ({result.format.confidence} confidence)
                    {result.format.isBase64Wrapped ? ' · Base64 wrapped' : ''}
                  </p>
                </div>
                {result.xray && result.xray.isArrayConfig && (
                  <div className="flex items-center gap-2 text-xs">
                    <span className="text-slate-500">Array Config:</span>
                    <select
                      value={result.xray.activeConfigIndex}
                      onChange={(e) =>
                        void runInspection(result.rawContent, 'text', Number(e.target.value))
                      }
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1"
                    >
                      {result.xray.allConfigs.map((_, idx) => (
                        <option key={idx} value={idx}>
                          Config #{idx + 1}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </div>

              {/* Completeness & Notices */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2">
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                    Configuration Completeness
                  </div>
                  <div className="text-sm font-medium">{result.validation.completeness.summary}</div>
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {result.validation.completeness.presentLevels.map((lvl) => (
                      <span
                        key={lvl}
                        className="px-2 py-0.5 rounded-md text-[11px] font-mono bg-slate-100 dark:bg-slate-800"
                      >
                        {lvl}
                      </span>
                    ))}
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 pt-1">
                    {result.validation.completeness.remnawaveAdminTemplateNote}
                  </p>
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2">
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                    Client UI & HWID Status
                  </div>
                  <div className="flex items-center gap-2 text-sm">
                    {result.headers.uiRestrictions.hideSettings ? (
                      <>
                        <Lock className="w-4 h-4 text-amber-500" />
                        <span className="font-medium text-amber-600 dark:text-amber-400">
                          hide-settings active (bypassed in inspector view)
                        </span>
                      </>
                    ) : (
                      <>
                        <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                        <span>No hide-settings restriction</span>
                      </>
                    )}
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    {result.headers.hwid.summary}
                  </p>
                  {result.headers.userInfo && (
                    <div className="pt-2 border-t border-slate-200 dark:border-slate-800 text-xs space-y-1">
                      <div>
                        Traffic: <strong>{formatBytes(result.headers.userInfo.used)}</strong> /{' '}
                        {formatBytes(result.headers.userInfo.total)}
                      </div>
                      {result.headers.userInfo.expireIso && (
                        <div>Expires: {new Date(result.headers.userInfo.expireIso).toLocaleString()}</div>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {/* Quick Stats */}
              <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                {[
                  { label: 'Parsed URIs', value: result.parsedUris.length },
                  { label: 'Inbounds', value: result.xray?.inbounds.length ?? 0 },
                  { label: 'Outbounds', value: result.xray?.outbounds.length ?? 0 },
                  { label: 'Routing Rules', value: result.routing?.rules.length ?? 0 },
                  { label: 'Diagnostics', value: result.diagnostics.length },
                ].map((stat) => (
                  <div
                    key={stat.label}
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4"
                  >
                    <div className="text-xs text-slate-500">{stat.label}</div>
                    <div className="text-2xl font-semibold mt-1">{stat.value}</div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* HTTP HEADERS */}
          {result && activeSection === 'headers' && (
            <section className="space-y-4">
              <h1 className="text-lg font-semibold">HTTP Headers & Metadata</h1>
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
                <table className="w-full text-xs">
                  <thead className="bg-slate-50 dark:bg-slate-800/60 text-left">
                    <tr>
                      <th className="p-3 font-medium">Header</th>
                      <th className="p-3 font-medium">Value</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {Object.entries(result.headers.rawHeaders).length === 0 && (
                      <tr>
                        <td colSpan={2} className="p-4 text-slate-500">
                          No HTTP headers (local text/file input).
                        </td>
                      </tr>
                    )}
                    {Object.entries(result.headers.rawHeaders).map(([k, v]) => (
                      <tr key={k}>
                        <td className="p-3 font-mono font-medium">{k}</td>
                        <td className="p-3 font-mono break-all text-slate-600 dark:text-slate-300">{v}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {Object.keys(result.headers.inlineMetadata).length > 0 && (
                <JsonViewer
                  title="Inline # Metadata"
                  value={JSON.stringify(result.headers.inlineMetadata, null, 2)}
                  theme={theme}
                  height="220px"
                />
              )}
            </section>
          )}

          {/* RAW RESPONSE */}
          {result && activeSection === 'raw' && (
            <section className="space-y-4">
              <h1 className="text-lg font-semibold">Raw & Decoded Response</h1>
              <JsonViewer
                title="Original Raw Response"
                value={result.rawContent}
                language={result.rawContent.trim().startsWith('{') || result.rawContent.trim().startsWith('[') ? 'json' : 'plaintext'}
                theme={theme}
                height="340px"
              />
              {result.decodedContent !== result.rawContent && (
                <JsonViewer
                  title="Decoded Payload"
                  value={result.decodedContent}
                  language={result.decodedContent.trim().startsWith('{') || result.decodedContent.trim().startsWith('[') ? 'json' : 'plaintext'}
                  theme={theme}
                  height="340px"
                />
              )}
            </section>
          )}

          {/* SERVERS */}
          {result && activeSection === 'servers' && (
            <section className="space-y-4">
              <h1 className="text-lg font-semibold">Servers & Outbounds</h1>
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="bg-slate-50 dark:bg-slate-800/60 text-left">
                    <tr>
                      <th className="p-3 font-medium">Tag / Name</th>
                      <th className="p-3 font-medium">Protocol</th>
                      <th className="p-3 font-medium">Address:Port</th>
                      <th className="p-3 font-medium">Transport</th>
                      <th className="p-3 font-medium">Security</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {(result.xray?.outbounds ?? []).map((ob) => (
                      <tr key={ob.index}>
                        <td className="p-3 font-medium">{ob.tag}</td>
                        <td className="p-3 font-mono">{ob.protocol}</td>
                        <td className="p-3 font-mono">
                          {ob.address ? `${ob.address}${ob.port ? `:${ob.port}` : ''}` : '—'}
                        </td>
                        <td className="p-3 font-mono">{ob.network ?? '—'}</td>
                        <td className="p-3 font-mono">{ob.security ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* XRAY JSON */}
          {result && activeSection === 'xray' && (
            <section className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h1 className="text-lg font-semibold">Xray JSON Inspector</h1>
                  {result.validation.completeness.isReconstructed && (
                    <p className="text-xs text-amber-600 dark:text-amber-400">
                      Reconstructed from proxy URIs — missing routing/DNS/balancers are not invented.
                    </p>
                  )}
                </div>
                <select
                  value={xraySection}
                  onChange={(e) => setXraySection(e.target.value as (typeof XRAY_SECTION_KEYS)[number])}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs"
                >
                  {XRAY_SECTION_KEYS.map((key) => (
                    <option key={key} value={key}>
                      Section: {key}
                    </option>
                  ))}
                </select>
              </div>
              <JsonViewer
                title={`Xray JSON — ${xraySection}`}
                value={getXraySectionText()}
                theme={theme}
                height="560px"
              />
            </section>
          )}

          {/* ROUTING */}
          {result && activeSection === 'routing' && (
            <section className="space-y-6">
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <h1 className="text-lg font-semibold">Native Xray Routing</h1>
                  {result.routing?.domainStrategy && (
                    <span className="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-100 dark:bg-slate-800">
                      domainStrategy: {result.routing.domainStrategy}
                    </span>
                  )}
                </div>

                {result.routing && result.routing.rules.length > 0 ? (
                  <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                    <table className="w-full text-xs">
                      <thead className="bg-slate-50 dark:bg-slate-800/60 text-left">
                        <tr>
                          <th className="p-3">#</th>
                          <th className="p-3">Matchers</th>
                          <th className="p-3">Target</th>
                          <th className="p-3">Action</th>
                          <th className="p-3">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                        {result.routing.rules.map((r) => (
                          <tr key={r.order}>
                            <td className="p-3 font-mono">{r.order}</td>
                            <td className="p-3 font-mono space-y-0.5">
                              {r.geosite.length > 0 && <div>geosite: {r.geosite.join(', ')}</div>}
                              {r.domains.length > 0 && <div>domain: {r.domains.join(', ')}</div>}
                              {r.geoip.length > 0 && <div>geoip: {r.geoip.join(', ')}</div>}
                              {r.ips.length > 0 && <div>ip: {r.ips.join(', ')}</div>}
                              {r.ports.length > 0 && <div>port: {r.ports.join(', ')}</div>}
                              {r.protocols.length > 0 && <div>protocol: {r.protocols.join(', ')}</div>}
                              {r.isCatchAll && <div className="text-amber-500">catch-all</div>}
                            </td>
                            <td className="p-3 font-mono">{r.outboundTag ?? r.balancerTag ?? '—'}</td>
                            <td className="p-3">{r.actionCategory}</td>
                            <td className="p-3">
                              {r.missingReferences.length > 0 ? (
                                <span className="text-red-500">Missing: {r.missingReferences.join(', ')}</span>
                              ) : r.unreachableReason ? (
                                <span className="text-amber-500">{r.unreachableReason}</span>
                              ) : (
                                <span className="text-emerald-500">OK</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-6 text-sm text-slate-500">
                    No native Xray routing rules present.
                  </div>
                )}
              </div>

              {/* Separate Happ Routing Profile Section */}
              {result.happRouting?.detected && (
                <div className="space-y-3 pt-4 border-t border-slate-200 dark:border-slate-800">
                  <h2 className="text-base font-semibold">
                    Happ Routing Profile (Separate from Xray Routing)
                  </h2>
                  <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2 text-xs">
                    <div>
                      Name: <strong>{String(result.happRouting.profile?.Name ?? 'Unnamed')}</strong> ·
                      RouteOrder: <code>{String(result.happRouting.profile?.RouteOrder ?? '—')}</code> ·
                      DomainStrategy: <code>{String(result.happRouting.profile?.DomainStrategy ?? '—')}</code>
                    </div>
                    {result.happRouting.readableRules.map((grp, idx) => (
                      <div key={idx} className="pt-1">
                        <span className="font-semibold uppercase">{grp.action}</span> ({grp.kind}):{' '}
                        <span className="font-mono">{grp.entries.join(', ')}</span>
                      </div>
                    ))}
                  </div>
                  {result.happRouting.decodedJsonString && (
                    <JsonViewer
                      title="Happ Routing Raw JSON"
                      value={JSON.stringify(result.happRouting.profile ?? {}, null, 2)}
                      theme={theme}
                      height="300px"
                    />
                  )}
                </div>
              )}
            </section>
          )}

          {/* DNS */}
          {result && activeSection === 'dns' && (
            <section className="space-y-4">
              <h1 className="text-lg font-semibold">DNS Configuration</h1>
              {result.xray && result.xray.dnsServers.length > 0 ? (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-slate-50 dark:bg-slate-800/60 text-left">
                      <tr>
                        <th className="p-3">#</th>
                        <th className="p-3">Address</th>
                        <th className="p-3">Domains</th>
                        <th className="p-3">Expect IPs</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {result.xray.dnsServers.map((srv) => (
                        <tr key={srv.index}>
                          <td className="p-3 font-mono">{srv.index + 1}</td>
                          <td className="p-3 font-mono">{srv.address}</td>
                          <td className="p-3 font-mono">{srv.domains?.join(', ') ?? '—'}</td>
                          <td className="p-3 font-mono">{srv.expectIPs?.join(', ') ?? '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-6 text-sm text-slate-500">
                  No Xray DNS configuration present.
                </div>
              )}
              {result.xray?.sections.dns.present && (
                <JsonViewer
                  title="dns.json"
                  value={JSON.stringify(result.xray.sections.dns.data, null, 2)}
                  theme={theme}
                  height="320px"
                />
              )}
            </section>
          )}

          {/* BALANCERS */}
          {result && activeSection === 'balancers' && (
            <section className="space-y-4">
              <h1 className="text-lg font-semibold">Balancers & Outbound Chains</h1>
              {result.routing && result.routing.balancers.length > 0 ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {result.routing.balancers.map((b) => (
                    <div
                      key={b.tag}
                      className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2 text-xs"
                    >
                      <div className="font-semibold text-sm">{b.tag}</div>
                      <div>Strategy: <code>{b.strategyType}</code></div>
                      <div>Selector: <code>{b.selector.join(', ')}</code></div>
                      <div>Matched Outbounds: <code>{b.matchedOutbounds.join(', ') || 'None'}</code></div>
                      {b.fallbackTag && <div>Fallback: <code>{b.fallbackTag}</code></div>}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-6 text-sm text-slate-500">
                  No routing balancers configured.
                </div>
              )}
            </section>
          )}

          {/* NETWORK GRAPH */}
          {result && activeSection === 'graph' && (
            <section className="space-y-4">
              <h1 className="text-lg font-semibold">Routing & Outbound Relationship Graph</h1>
              {result.routing ? (
                <NetworkGraph routing={result.routing} theme={theme} />
              ) : (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-6 text-sm text-slate-500">
                  No Xray routing graph available.
                </div>
              )}
            </section>
          )}

          {/* DIAGNOSTICS */}
          {result && activeSection === 'diagnostics' && (
            <section className="space-y-3">
              <h1 className="text-lg font-semibold">Diagnostics</h1>
              {result.diagnostics.map((d) => (
                <div
                  key={d.id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-start gap-3"
                >
                  {d.severity === 'error' ? (
                    <ShieldAlert className="w-4 h-4 text-red-500 mt-0.5 shrink-0" />
                  ) : d.severity === 'warning' ? (
                    <AlertTriangle className="w-4 h-4 text-amber-500 mt-0.5 shrink-0" />
                  ) : (
                    <Info className="w-4 h-4 text-indigo-500 mt-0.5 shrink-0" />
                  )}
                  <div className="text-xs space-y-1">
                    <div className="font-semibold">
                      [{d.category}] {d.title}
                    </div>
                    <div className="text-slate-600 dark:text-slate-300">{d.message}</div>
                  </div>
                </div>
              ))}
            </section>
          )}

          {/* EXPORT */}
          {result && activeSection === 'export' && (
            <section className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h1 className="text-lg font-semibold">Export Inspection Artifacts</h1>
                <div className="flex items-center gap-4">
                  <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                    <input
                      type="checkbox"
                      checked={maskSensitive}
                      onChange={(e) => {
                        setMaskSensitive(e.target.checked);
                        setExportFiles(null);
                      }}
                      className="rounded"
                    />
                    Mask sensitive data (UUID, tokens, passwords, HWID)
                  </label>
                  <button
                    type="button"
                    onClick={handleGenerateExport}
                    className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium"
                  >
                    Generate Export Files
                  </button>
                </div>
              </div>

              {exportFiles && (
                <div className="space-y-4">
                  <div className="flex flex-wrap gap-2">
                    {(Object.keys(exportFiles) as ExportFileName[]).map((fname) => (
                      <div key={fname} className="inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                        <button
                          type="button"
                          onClick={() => setActiveExportFile(fname)}
                          className={`px-3 py-1.5 text-xs font-mono ${
                            activeExportFile === fname
                              ? 'bg-indigo-600 text-white'
                              : 'bg-white dark:bg-slate-900'
                          }`}
                        >
                          {fname}
                        </button>
                        <button
                          type="button"
                          onClick={() => downloadFile(fname, exportFiles[fname])}
                          className="px-2 py-1.5 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700"
                          title={`Download ${fname}`}
                        >
                          <Download className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>
                  <JsonViewer
                    title={activeExportFile}
                    value={exportFiles[activeExportFile]}
                    language={activeExportFile.endsWith('.json') ? 'json' : 'plaintext'}
                    theme={theme}
                    height="460px"
                  />
                </div>
              )}
            </section>
          )}

          {/* COMPARE */}
          {activeSection === 'compare' && (
            <section className="space-y-4">
              <h1 className="text-lg font-semibold">Compare Configurations</h1>
              <CompareView history={history} theme={theme} />
            </section>
          )}
        </main>
      </div>
    </div>
  );
}
