import fs from 'node:fs';
import path from 'node:path';
import cors from '@fastify/cors';
import fastifyStatic from '@fastify/static';
import {
  buildExportBundle,
  decodeInputLink,
  inspectSubscription,
  type InspectionResult,
} from '@xsi/core';
import Fastify, { type FastifyInstance } from 'fastify';
import { z } from 'zod';

const InspectRequestSchema = z.object({
  input: z.string().min(1, 'Input is required').max(5 * 1024 * 1024),
  inputType: z.enum(['url', 'incy', 'happ-routing', 'text', 'file']).optional(),
  userAgent: z.string().max(512).optional(),
  hwid: z.string().max(128).optional(),
  deviceOs: z.string().max(64).optional(),
  extraHeaders: z.record(z.string().max(1024)).optional(),
  activeConfigIndex: z.number().int().min(0).optional(),
});

const DecodeLinkRequestSchema = z.object({
  input: z.string().min(1).max(16384),
});

const ExportRequestSchema = z.object({
  result: z.record(z.unknown()),
  maskSensitive: z.boolean().default(true),
});

export interface BuildServerOptions {
  logger?: boolean;
  staticDir?: string;
}

export async function buildServer(options: BuildServerOptions = {}): Promise<FastifyInstance> {
  const app = Fastify({
    logger: options.logger ?? false,
    bodyLimit: 6 * 1024 * 1024,
  });

  await app.register(cors, {
    origin: true,
    methods: ['GET', 'POST', 'OPTIONS'],
  });

  app.get('/api/health', async () => {
    return { status: 'ok', service: 'xray-subscription-inspector', version: '1.0.0' };
  });

  app.post('/api/decode-link', async (request, reply) => {
    const parsed = DecodeLinkRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.status(400).send({
        error: 'Invalid request body',
        issues: parsed.error.issues,
      });
    }
    return decodeInputLink(parsed.data.input);
  });

  app.post('/api/inspect', async (request, reply) => {
    const parsed = InspectRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.status(400).send({
        error: 'Invalid request body',
        issues: parsed.error.issues,
      });
    }

    const result = await inspectSubscription({
      input: parsed.data.input,
      inputType: parsed.data.inputType,
      userAgent: parsed.data.userAgent,
      hwid: parsed.data.hwid,
      deviceOs: parsed.data.deviceOs,
      extraHeaders: parsed.data.extraHeaders,
      activeConfigIndex: parsed.data.activeConfigIndex,
    });

    return result;
  });

  app.post('/api/export', async (request, reply) => {
    const parsed = ExportRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.status(400).send({
        error: 'Invalid request body',
        issues: parsed.error.issues,
      });
    }

    const files = buildExportBundle(parsed.data.result as unknown as InspectionResult, {
      maskSensitive: parsed.data.maskSensitive,
    });
    return { files };
  });

  if (options.staticDir && fs.existsSync(options.staticDir)) {
    await app.register(fastifyStatic, {
      root: path.resolve(options.staticDir),
      prefix: '/',
    });

    app.setNotFoundHandler((req, reply) => {
      if (req.url.startsWith('/api/')) {
        return reply.status(404).send({ error: 'Not Found' });
      }
      return reply.sendFile('index.html');
    });
  }

  return app;
}
