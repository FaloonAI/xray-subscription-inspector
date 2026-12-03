import { DiffEditor } from '@monaco-editor/react';
import { useState } from 'react';
import type { InspectionResult } from '../types';

interface CompareViewProps {
  history: InspectionResult[];
  theme: 'light' | 'dark';
}

export function CompareView({ history, theme }: CompareViewProps) {
  const [leftId, setLeftId] = useState<string>(history[0]?.id ?? '');
  const [rightId, setRightId] = useState<string>(history[1]?.id ?? history[0]?.id ?? '');

  if (history.length < 2) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-6 text-sm text-slate-500 dark:text-slate-400">
        Inspect at least two subscriptions or configurations in this session to compare them side-by-side.
      </div>
    );
  }

  const left = history.find((h) => h.id === leftId) ?? history[0];
  const right = history.find((h) => h.id === rightId) ?? history[1];

  const leftJson = JSON.stringify(left.xray?.rawJson ?? left.decodedContent, null, 2);
  const rightJson = JSON.stringify(right.xray?.rawJson ?? right.decodedContent, null, 2);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div>
          <label className="block text-xs font-medium text-slate-500 mb-1">Left (Original)</label>
          <select
            value={left.id}
            onChange={(e) => setLeftId(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
          >
            {history.map((h) => (
              <option key={h.id} value={h.id}>
                {h.headers.profileTitleDecoded || h.format.format} — {new Date(h.inspectedAt).toLocaleTimeString()}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-500 mb-1">Right (Modified / Target)</label>
          <select
            value={right.id}
            onChange={(e) => setRightId(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
          >
            {history.map((h) => (
              <option key={h.id} value={h.id}>
                {h.headers.profileTitleDecoded || h.format.format} — {new Date(h.inspectedAt).toLocaleTimeString()}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3">
          <div className="text-slate-500">Servers / Outbounds</div>
          <div className="font-semibold mt-1">
            {left.xray?.outbounds.length ?? left.parsedUris.length} vs{' '}
            {right.xray?.outbounds.length ?? right.parsedUris.length}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3">
          <div className="text-slate-500">Routing Rules</div>
          <div className="font-semibold mt-1">
            {left.routing?.rules.length ?? 0} vs {right.routing?.rules.length ?? 0}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3">
          <div className="text-slate-500">DNS Servers</div>
          <div className="font-semibold mt-1">
            {left.xray?.dnsServers.length ?? 0} vs {right.xray?.dnsServers.length ?? 0}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3">
          <div className="text-slate-500">Completeness</div>
          <div className="font-semibold mt-1 truncate">
            {left.validation.completeness.primaryLevel} vs {right.validation.completeness.primaryLevel}
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden">
        <DiffEditor
          height="500px"
          language="json"
          original={leftJson}
          modified={rightJson}
          theme={theme === 'dark' ? 'vs-dark' : 'light'}
          options={{
            readOnly: true,
            minimap: { enabled: false },
            fontSize: 13,
          }}
        />
      </div>
    </div>
  );
}
