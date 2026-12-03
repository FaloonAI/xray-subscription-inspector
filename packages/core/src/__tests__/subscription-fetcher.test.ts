import { EventEmitter } from 'node:events';
import https from 'node:https';
import { Readable } from 'node:stream';
import { deflateSync, gzipSync } from 'node:zlib';
import { expect, it, vi } from 'vitest';
import { fetchSubscription } from '../subscription-fetcher.js';

it.each([
  { encoding: 'gzip', compress: gzipSync },
  { encoding: 'deflate', compress: deflateSync },
])('decodes $encoding and drops captured headers on a cross-origin redirect', async ({ encoding, compress }) => {
  const sentHeaders: Array<https.RequestOptions['headers']> = [];
  const request = vi.spyOn(https, 'request').mockImplementation((options, callback) => {
    const headers = (options as https.RequestOptions).headers;
    sentHeaders.push(headers);
    const first = sentHeaders.length === 1;
    return Object.assign(new EventEmitter(), {
      end() {
        const response = Readable.from(first ? [] : [compress('{"outbounds":[]}')]);
        Object.assign(response, {
          statusCode: first ? 302 : 200,
          headers: first ? { location: 'https://8.8.4.4/final' } : { 'content-encoding': encoding },
        });
        if (typeof callback === 'function') callback(response as never);
      },
    }) as ReturnType<typeof https.request>;
  });

  try {
    const result = await fetchSubscription({
      url: 'https://8.8.8.8/sub',
      userAgent: 'Happ/1.0',
      deviceOs: 'Linux',
      extraHeaders: {
        'User-Agent': 'NEIX/0.5.7/Windows',
        'X-Device-OS': 'Windows',
        'X-Ver-Os': '11',
        Host: 'captured.example',
        'Accept-Encoding': 'gzip, deflate',
      },
    });
    expect(result.ok, result.error).toBe(true);
    expect(result.rawBody).toBe('{"outbounds":[]}');
    expect(sentHeaders).toEqual([
      {
        accept: 'application/json, text/plain, */*',
        'accept-encoding': 'gzip, deflate',
        'user-agent': 'NEIX/0.5.7/Windows',
        'x-device-os': 'Windows',
        'x-ver-os': '11',
      },
      {
        accept: 'application/json, text/plain, */*',
        'accept-encoding': 'gzip, deflate',
        'user-agent': 'Happ/1.0',
      },
    ]);
  } finally {
    request.mockRestore();
  }
});
