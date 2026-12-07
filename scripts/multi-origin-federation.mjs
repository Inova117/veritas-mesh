#!/usr/bin/env node
/**
 * Veritas Mesh — Real 4-Origin Multi-Origin Federation Launcher
 *
 * Launches 4 independent HTTP origins in parallel:
 *   - http://127.0.0.1:4600  Veritas Hub (Coordinator Origin)
 *   - http://127.0.0.1:4601  ClinicalTrials & OpenFDA Peer Origin
 *   - http://127.0.0.1:4602  NANDA Trust Registry Peer Origin
 *   - http://127.0.0.1:4603  Climate & Compute Peer Origin
 *
 * Each peer origin serves its own `/agent-manifest.json`, `/agent-network.json`,
 * `/links.json`, `/peer-runtime.html`, and `/peer-agent-runtime.js` with strict
 * `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin` headers.
 */
import { execSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIST_DIR = path.join(ROOT_DIR, 'dist');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.hocon': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

export const MULTI_ORIGIN_TOPOLOGY = {
  hub: { id: 'veritas-mesh.hub', name: 'Veritas Hub (Coordinator)', port: 4600, origin: 'http://127.0.0.1:4600' },
  peers: [
    {
      id: 'clinical-trials',
      name: 'ClinicalTrials & OpenFDA Peer',
      port: 4601,
      origin: 'http://127.0.0.1:4601',
      dir: path.join(PUBLIC_DIR, 'federation', 'clinical-trials'),
    },
    {
      id: 'nanda-registry',
      name: 'NANDA Trust Registry Peer',
      port: 4602,
      origin: 'http://127.0.0.1:4602',
      dir: path.join(PUBLIC_DIR, 'federation', 'nanda-registry'),
    },
    {
      id: 'climate-compute',
      name: 'Climate & Compute Peer',
      port: 4603,
      origin: 'http://127.0.0.1:4603',
      dir: path.join(PUBLIC_DIR, 'federation', 'climate-compute'),
    },
  ],
};

function createHubServer(hubOrigin) {
  const csp =
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; worker-src 'self' blob:; frame-src 'self' https: http://127.0.0.1:* http://localhost:*; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; object-src 'none'; base-uri 'self';";

  return http.createServer((req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-OAW-Signature, X-OAW-Origin',
      });
      res.end();
      return;
    }

    const reqPath = (req.url ?? '/').split('?')[0];
    let filePath = path.join(DIST_DIR, reqPath === '/' ? 'index.html' : reqPath);
    if (existsSync(filePath) && statSync(filePath).isDirectory()) {
      filePath = path.join(filePath, 'index.html');
    }
    if (!existsSync(filePath)) {
      filePath = path.join(DIST_DIR, 'index.html');
    }

    const ext = path.extname(filePath);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, X-OAW-Signature, X-OAW-Origin',
      'Access-Control-Expose-Headers': 'Access-Control-Allow-Origin, Cross-Origin-Resource-Policy, X-OAW-Origin',
      'Cross-Origin-Resource-Policy': 'cross-origin',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Content-Security-Policy': csp,
      'X-OAW-Origin': hubOrigin,
    });
    res.end(readFileSync(filePath));
  });
}

function createPeerServer(peer, hubOrigin) {
  const peerRuntimeHtml = readFileSync(path.join(PUBLIC_DIR, 'peer-runtime.html'), 'utf8');
  const peerRuntimeJs = readFileSync(path.join(PUBLIC_DIR, 'federation', 'peer-agent-runtime.js'), 'utf8');
  const peerIndexHtml = readFileSync(path.join(peer.dir, 'index.html'), 'utf8').replace(
    '../peer-agent-runtime.js',
    './peer-agent-runtime.js',
  );
  const linksPayload = JSON.stringify(
    {
      protocol: 'nsdeploy-link/v1',
      peer_id: peer.id,
      origin: peer.origin,
      manifest_url: `${peer.origin}/agent-manifest.json`,
      network_url: `${peer.origin}/agent-network.json`,
      runtime_url: `${peer.origin}/peer-runtime.html`,
      coordinator_hub: hubOrigin,
    },
    null,
    2,
  );

  const baseHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-OAW-Signature, X-OAW-Origin',
    'Access-Control-Expose-Headers': 'Access-Control-Allow-Origin, Cross-Origin-Resource-Policy, X-OAW-Peer-Origin',
    'Cross-Origin-Resource-Policy': 'cross-origin',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-OAW-Peer-Origin': peer.origin,
  };

  return http.createServer((req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, baseHeaders);
      res.end();
      return;
    }

    const reqPath = (req.url ?? '/').split('?')[0];

    if (reqPath === '/peer-runtime.html') {
      res.writeHead(200, { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8' });
      res.end(peerRuntimeHtml);
      return;
    }

    if (reqPath === '/peer-agent-runtime.js' || reqPath === '/federation/peer-agent-runtime.js') {
      res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/javascript; charset=utf-8' });
      res.end(peerRuntimeJs);
      return;
    }

    if (reqPath === '/links.json') {
      res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
      res.end(linksPayload);
      return;
    }

    if (reqPath === '/' || reqPath === '/index.html') {
      res.writeHead(200, { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8' });
      res.end(peerIndexHtml);
      return;
    }

    const cleanRel = reqPath.replace(/^\/+/, '');
    const candidate = path.join(peer.dir, cleanRel);
    if (candidate.startsWith(peer.dir) && existsSync(candidate) && statSync(candidate).isFile()) {
      const ext = path.extname(candidate);
      res.writeHead(200, { ...baseHeaders, 'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream' });
      res.end(readFileSync(candidate));
      return;
    }

    res.writeHead(404, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not found', path: reqPath, peer: peer.id }));
  });
}

async function listen(server, port) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
}

export async function startMultiOriginFederation(options = {}) {
  const autoBuild = options.autoBuild ?? true;
  if (!existsSync(path.join(DIST_DIR, 'index.html'))) {
    if (!autoBuild) throw new Error('dist/index.html missing — run `pnpm build` first.');
    execSync('pnpm run build', { cwd: ROOT_DIR, stdio: 'inherit' });
  }

  const hubPort = options.hubPort ?? MULTI_ORIGIN_TOPOLOGY.hub.port;
  const hubOrigin = `http://127.0.0.1:${hubPort}`;
  const servers = [];

  const hubServer = createHubServer(hubOrigin);
  await listen(hubServer, hubPort);
  servers.push(hubServer);

  const peerOrigins = {};
  for (const peer of MULTI_ORIGIN_TOPOLOGY.peers) {
    const port = options.peerPorts?.[peer.id] ?? peer.port;
    const origin = `http://127.0.0.1:${port}`;
    const peerServer = createPeerServer({ ...peer, port, origin }, hubOrigin);
    await listen(peerServer, port);
    servers.push(peerServer);
    peerOrigins[peer.id] = origin;
  }

  return {
    hubOrigin,
    peerOrigins,
    async close() {
      await Promise.all(
        servers.map(
          (srv) =>
            new Promise((resolve) => {
              srv.close(() => resolve());
            }),
        ),
      );
    },
  };
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectRun) {
  const cluster = await startMultiOriginFederation({ autoBuild: true });
  console.log('\nVeritas Mesh — 4-Origin Real Cross-Origin Federation Cluster ONLINE:');
  console.log(`  [HUB]      ${cluster.hubOrigin}  (Veritas Hub Coordinator)`);
  console.log(`  [PEER 1]   ${cluster.peerOrigins['clinical-trials']}  (ClinicalTrials & OpenFDA)`);
  console.log(`  [PEER 2]   ${cluster.peerOrigins['nanda-registry']}  (NANDA Trust Registry)`);
  console.log(`  [PEER 3]   ${cluster.peerOrigins['climate-compute']}  (Climate & Compute)`);
  console.log('\nOpen http://127.0.0.1:4600 -> Federation -> "Live Cross-Origin Sandboxed Iframes"');
  console.log('Press Ctrl+C to stop all 4 HTTP origins.\n');

  const shutdown = async () => {
    await cluster.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
