/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const rootDir = import.meta.dirname || process.cwd();
const distDir = path.resolve(rootDir, 'dist');
const serverBundlePath = path.join(distDir, 'server.mjs');
const serverSourcePath = path.join(rootDir, 'server.ts');

async function ensureServerBundle() {
  if (fs.existsSync(serverBundlePath)) {
    return;
  }
  const esbuild = await import('esbuild');
  fs.mkdirSync(distDir, { recursive: true });
  await esbuild.build({
    entryPoints: [serverSourcePath],
    bundle: true,
    platform: 'node',
    format: 'esm',
    packages: 'external',
    outfile: serverBundlePath,
  });
}

async function ensureFrontendBundle() {
  const explicitDist = (process.env.TRUSTFABRIC_DIST_DIR || '').trim();
  if (explicitDist) {
    return;
  }
  const indexHtml = path.join(distDir, 'index.html');
  if (fs.existsSync(indexHtml)) {
    return;
  }
  const vite = await import('vite');
  await vite.build({ root: rootDir });
}

async function boot() {
  try {
    await ensureFrontendBundle();
    await ensureServerBundle();
    await import(pathToFileURL(serverBundlePath).href);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const entry = JSON.stringify({
      timestamp: new Date().toISOString(),
      level: 'error',
      service: 'trustfabric-nexus',
      event: 'server_entry_fatal_error',
      nodeVersion: process.version,
      message,
    });
    console.log(entry);
    console.error(entry);
    process.exit(1);
  }
}

boot();
