import type { ExportFiles, InspectionResult } from './types';

export interface InspectPayload {
  input: string;
  inputType?: 'url' | 'incy' | 'happ-routing' | 'text' | 'file';
  userAgent?: string;
  hwid?: string;
  deviceOs?: string;
  extraHeaders?: Record<string, string>;
  activeConfigIndex?: number;
}

export async function inspectSubscriptionApi(payload: InspectPayload): Promise<InspectionResult> {
  const res = await fetch('/api/inspect', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || `Request failed (${res.status})`);
  }
  return res.json();
}

export async function exportInspectionApi(
  result: InspectionResult,
  maskSensitive: boolean,
): Promise<ExportFiles> {
  const res = await fetch('/api/export', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ result, maskSensitive }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || `Export failed (${res.status})`);
  }
  const data = (await res.json()) as { files: ExportFiles };
  return data.files;
}
