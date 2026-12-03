import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildServer } from './app.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT ?? 3001);
const host = process.env.HOST ?? '0.0.0.0';
const staticDir = process.env.STATIC_DIR ?? path.resolve(__dirname, '../../web/dist');

const app = await buildServer({
  logger: false,
  staticDir,
});

try {
  await app.listen({ port, host });
  console.log(`Xray Subscription Inspector API listening on http://${host}:${port}`);
} catch (err) {
  console.error('Failed to start server:', err);
  process.exit(1);
}
