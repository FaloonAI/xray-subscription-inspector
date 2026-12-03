import { describe, expect, it } from 'vitest';
import {
  SYNTHETIC_FULL_XRAY_JSON,
  SYNTHETIC_INCY_LINK,
  SYNTHETIC_SUB_URL,
} from '../../../../packages/core/src/__tests__/fixtures.js';
import { buildServer } from '../app.js';

describe('Fastify API integration', () => {
  it('GET /api/health returns ok', async () => {
    const app = await buildServer({ logger: false });
    const res = await app.inject({ method: 'GET', url: '/api/health' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ status: 'ok' });
    await app.close();
  });

  it('POST /api/decode-link decodes synthetic incy://crypt1 link', async () => {
    const app = await buildServer({ logger: false });
    const res = await app.inject({
      method: 'POST',
      url: '/api/decode-link',
      payload: { input: SYNTHETIC_INCY_LINK },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({
      kind: 'incy',
      decodedUrl: SYNTHETIC_SUB_URL,
    });
    await app.close();
  });

  it('POST /api/inspect inspects Xray JSON and POST /api/export masks secrets', async () => {
    const app = await buildServer({ logger: false });
    const inspectRes = await app.inject({
      method: 'POST',
      url: '/api/inspect',
      payload: { input: JSON.stringify(SYNTHETIC_FULL_XRAY_JSON) },
    });
    expect(inspectRes.statusCode).toBe(200);
    const inspected = inspectRes.json();
    expect(inspected.validation.completeness.primaryLevel).toBe('full_xray_json');

    const exportRes = await app.inject({
      method: 'POST',
      url: '/api/export',
      payload: { result: inspected, maskSensitive: true },
    });
    expect(exportRes.statusCode).toBe(200);
    const { files } = exportRes.json();
    expect(files['xray.json']).not.toContain('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee');
    expect(files['diagnostics.json']).toBeTruthy();
    await app.close();
  });
});
