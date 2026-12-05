#!/usr/bin/env node
/**
 * Prepares 4 independent static deployment bundles (1 Hub + 3 Cross-Origin Peers)
 * under deploy/multi-origin/ so Veritas Mesh can be deployed across 4 distinct HTTPS origins
 * (Vercel / Cloudflare Pages / Netlify / AWS S3+CloudFront) with zero code edits.
 *
 * Usage:
 *   node scripts/prepare-multi-origin.mjs \
 *     --nanda https://nanda.your-domain.dev \
 *     --clinical https://clinical.your-domain.dev \
 *     --climate https://climate.your-domain.dev
 */

import { cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(process.cwd());
const outRoot = resolve(root, 'deploy/multi-origin');

function getArg(flag, fallback) {
  const idx = process.argv.indexOf(flag);
  return idx !== -1 && process.argv[idx + 1] ? process.argv[idx + 1].replace(/\/+$/, '') : fallback;
}

const nandaOrigin = getArg('--nanda', 'https://nanda-peer.veritas-mesh.dev');
const clinicalOrigin = getArg('--clinical', 'https://clinical-peer.veritas-mesh.dev');
const climateOrigin = getArg('--climate', 'https://climate-peer.veritas-mesh.dev');

const corsVercel = {
  headers: [
    {
      source: '/(.*)',
      headers: [
        { key: 'Access-Control-Allow-Origin', value: '*' },
        { key: 'Access-Control-Allow-Methods', value: 'GET, OPTIONS' },
        { key: 'Access-Control-Allow-Headers', value: 'Content-Type, X-OAW-Signature, X-OAW-Origin' },
        { key: 'Cross-Origin-Resource-Policy', value: 'cross-origin' },
      ],
    },
  ],
};

const corsCloudflareHeaders = `/*
  Access-Control-Allow-Origin: *
  Access-Control-Allow-Methods: GET, OPTIONS
  Access-Control-Allow-Headers: Content-Type, X-OAW-Signature, X-OAW-Origin
  Cross-Origin-Resource-Policy: cross-origin
`;

const peerDirs = [
  { id: 'nanda-registry', origin: nandaOrigin },
  { id: 'clinical-trials', origin: clinicalOrigin },
  { id: 'climate-compute', origin: climateOrigin },
];

for (const peer of peerDirs) {
  const target = resolve(outRoot, peer.id);
  mkdirSync(target, { recursive: true });
  cpSync(resolve(root, 'public/federation', peer.id), target, { recursive: true });
  cpSync(resolve(root, 'public/federation/peer-agent-runtime.js'), resolve(target, 'peer-agent-runtime.js'));
  cpSync(resolve(root, 'public/peer-runtime.html'), resolve(target, 'peer-runtime.html'));

  // Rewrite relative ../peer-agent-runtime.js import to ./peer-agent-runtime.js for standalone root hosting
  const htmlPath = resolve(target, 'index.html');
  const html = readFileSync(htmlPath, 'utf8').replace('../peer-agent-runtime.js', './peer-agent-runtime.js');
  writeFileSync(htmlPath, html, 'utf8');

  writeFileSync(resolve(target, 'vercel.json'), JSON.stringify(corsVercel, null, 2), 'utf8');
  writeFileSync(resolve(target, '_headers'), corsCloudflareHeaders, 'utf8');
}

// Generate hub multi-origin .env.production & rewritten agent-manifest.json preview
const hubEnv = [
  `VITE_PEER_NANDA_ORIGIN=${nandaOrigin}`,
  `VITE_PEER_CLINICAL_ORIGIN=${clinicalOrigin}`,
  `VITE_PEER_CLIMATE_COMPUTE_ORIGIN=${climateOrigin}`,
  '',
].join('\n');

mkdirSync(resolve(outRoot, 'hub'), { recursive: true });
writeFileSync(resolve(outRoot, 'hub/.env.production'), hubEnv, 'utf8');

const manifest = JSON.parse(readFileSync(resolve(root, 'public/agent-manifest.json'), 'utf8'));
manifest.allowed_peers = [nandaOrigin, clinicalOrigin, climateOrigin];
manifest.peer_links = {
  'nanda-registry': `${nandaOrigin}/agent-manifest.json`,
  'clinical-trials': `${clinicalOrigin}/agent-manifest.json`,
  'climate-compute': `${climateOrigin}/agent-manifest.json`,
};
writeFileSync(resolve(outRoot, 'hub/agent-manifest.multi-origin.json'), JSON.stringify(manifest, null, 2), 'utf8');

console.log('Prepared 4-origin static deployment kit in deploy/multi-origin/:');
console.log(`  1. Hub env:          deploy/multi-origin/hub/.env.production`);
console.log(`  2. NANDA Peer:       deploy/multi-origin/nanda-registry/  -> ${nandaOrigin}`);
console.log(`  3. Clinical Peer:    deploy/multi-origin/clinical-trials/ -> ${clinicalOrigin}`);
console.log(`  4. Climate Peer:     deploy/multi-origin/climate-compute/ -> ${climateOrigin}`);
