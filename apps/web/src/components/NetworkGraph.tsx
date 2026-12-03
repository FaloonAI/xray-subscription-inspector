import {
  Background,
  Controls,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import { useMemo } from 'react';
import type { RoutingAnalysisResult } from '../types';

interface NetworkGraphProps {
  routing: RoutingAnalysisResult;
  theme: 'light' | 'dark';
}

const COLUMN_X: Record<string, number> = {
  inbound: 40,
  rule: 320,
  balancer: 620,
  outbound: 920,
  dns: 920,
  missing: 920,
};

const KIND_STYLES: Record<string, { bg: string; border: string; text: string }> = {
  inbound: { bg: '#eff6ff', border: '#3b82f6', text: '#1e3a8a' },
  rule: { bg: '#f8fafc', border: '#64748b', text: '#0f172a' },
  balancer: { bg: '#faf5ff', border: '#a855f7', text: '#581c87' },
  outbound: { bg: '#ecfdf5', border: '#10b981', text: '#064e3b' },
  dns: { bg: '#fffbeb', border: '#f59e0b', text: '#78350f' },
  missing: { bg: '#fef2f2', border: '#ef4444', text: '#7f1d1d' },
};

const KIND_STYLES_DARK: Record<string, { bg: string; border: string; text: string }> = {
  inbound: { bg: '#172554', border: '#3b82f6', text: '#dbeafe' },
  rule: { bg: '#1e293b', border: '#64748b', text: '#f1f5f9' },
  balancer: { bg: '#3b0764', border: '#a855f7', text: '#f3e8ff' },
  outbound: { bg: '#064e3b', border: '#10b981', text: '#d1fae5' },
  dns: { bg: '#451a03', border: '#f59e0b', text: '#fef3c7' },
  missing: { bg: '#450a0a', border: '#ef4444', text: '#fee2e2' },
};

export function NetworkGraph({ routing, theme }: NetworkGraphProps) {
  const { nodes, edges } = useMemo(() => {
    const rowCounts: Record<string, number> = {
      inbound: 0,
      rule: 0,
      balancer: 0,
      outbound: 0,
    };

    const palette = theme === 'dark' ? KIND_STYLES_DARK : KIND_STYLES;

    const rfNodes: Node[] = routing.graph.nodes.map((n) => {
      const colKey = n.kind === 'dns' || n.kind === 'missing' ? 'outbound' : n.kind;
      const row = rowCounts[colKey] ?? 0;
      rowCounts[colKey] = row + 1;
      const style = palette[n.kind] ?? palette.rule;

      return {
        id: n.id,
        position: {
          x: COLUMN_X[n.kind] ?? 320,
          y: 40 + row * 96,
        },
        data: {
          label: (
            <div className="text-left">
              <div className="text-[10px] uppercase tracking-wider opacity-75 font-semibold">
                {n.kind}
              </div>
              <div className="text-xs font-semibold truncate max-w-[180px]">{n.label}</div>
              {n.subtitle && (
                <div className="text-[11px] opacity-80 truncate max-w-[180px]">{n.subtitle}</div>
              )}
            </div>
          ),
        },
        style: {
          background: style.bg,
          border: `1.5px solid ${style.border}`,
          color: style.text,
          borderRadius: '10px',
          padding: '8px 12px',
          width: 210,
        },
      };
    });

    const rfEdges: Edge[] = routing.graph.edges.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label,
      animated: e.kind === 'rule-to-balancer' || e.kind === 'outbound-chain',
      style: {
        stroke:
          e.kind === 'missing'
            ? '#ef4444'
            : e.kind === 'balancer-to-outbound'
              ? '#a855f7'
              : e.kind === 'outbound-chain'
                ? '#f59e0b'
                : '#64748b',
        strokeWidth: e.kind === 'missing' ? 2 : 1.5,
      },
    }));

    return { nodes: rfNodes, edges: rfEdges };
  }, [routing, theme]);

  if (nodes.length === 0) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-8 text-center text-sm text-slate-500">
        No inbounds, routing rules, balancers, or outbounds available to visualize.
      </div>
    );
  }

  return (
    <div className="h-[600px] rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden bg-slate-50 dark:bg-slate-950">
      <ReactFlow nodes={nodes} edges={edges} fitView>
        <Background />
        <Controls />
        <MiniMap />
      </ReactFlow>
    </div>
  );
}
