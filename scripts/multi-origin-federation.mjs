#!/usr/bin/env node
/**
 * Veritas Mesh — Real 4-Origin Multi-Origin Federation Launcher (V9 Hardened)
 *
 * Launches 4 independent HTTP origins in parallel:
 *   - http://127.0.0.1:4600  Veritas Hub (Coordinator Origin; X-Frame-Options: DENY + frame-ancestors 'none')
 *   - http://127.0.0.1:4601  ClinicalTrials & OpenFDA Peer Origin
 *   - http://127.0.0.1:4602  NANDA Trust Registry Peer Origin
 *   - http://127.0.0.1:4603  Climate & Compute Peer Origin
 *
 * Each peer origin mints an independent Origin Root ECDSA P-256 keypair published at:
 *   - GET  /.well-known/did.json     (W3C did:web Document with pinned P-256 publicKeyJwk)
 *   - GET  /.well-known/agent.json   (A2A AgentCard)
 *   - POST /oaw/attest-session       (Signs sandboxed iframe's non-extractable session key!)
 *   - POST /mcp                      (Real MCP Streamable HTTP: initialize, tools/list, tools/call)
 *   - GET  /agent-manifest.json, /agent-network.json, /links.json, /peer-runtime.html, /peer-agent-runtime.js
 */
import { execSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIST_DIR = path.join(ROOT_DIR, 'dist');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const encoder = new TextEncoder();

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

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function bytesToBase64Url(bytes) {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(str) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', encoder.encode(str));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function mintOriginRootIdentity(originUrl) {
  const hostEncoded = new URL(originUrl).host.replace(':', '%3A');
  const did = `did:web:${hostEncoded}`;
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify'],
  );
  const publicKeyJwk = await globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const thumbprint = (
    await sha256Hex(canonicalJson({ crv: publicKeyJwk.crv, kty: publicKeyJwk.kty, x: publicKeyJwk.x, y: publicKeyJwk.y }))
  ).slice(0, 24);
  return { did, keyPair, publicKeyJwk, thumbprint };
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 256_000) reject(new Error('Body too large'));
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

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
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; worker-src 'self' blob:; frame-src 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; object-src 'none'; base-uri 'self';";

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
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Content-Security-Policy': csp,
      'X-OAW-Origin': hubOrigin,
    });
    res.end(readFileSync(filePath));
  });
}

async function executeLiveMcpOrA2aTool(peerId, did, toolName, args = {}) {
  if (toolName === 'clinical.search_trials') {
    const cond = String(args.condition || 'non-small cell lung cancer');
    const pageSize = Math.min(5, Math.max(1, Number(args.page_size || 3)));
    const url = `https://clinicaltrials.gov/api/v2/studies?query.cond=${encodeURIComponent(cond)}&filter.overallStatus=RECRUITING&pageSize=${pageSize}&format=json`;
    try {
      const r = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(4500) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = await r.json();
      const studies = (d.studies || []).map((s) => ({
        nct_id: s.protocolSection?.identificationModule?.nctId || 'UNKNOWN',
        title: s.protocolSection?.identificationModule?.briefTitle || 'Untitled',
        status: s.protocolSection?.statusModule?.overallStatus || 'RECRUITING',
      }));
      return { peer: peerId, did, tool: toolName, condition: cond, phi_transmitted: false, studies, data_source: 'clinicaltrials-gov-v2-live', provenance_url: url };
    } catch (err) {
      return { peer: peerId, did, tool: toolName, data_source: 'upstream_unavailable', error: err instanceof Error ? err.message : String(err) };
    }
  }
  if (toolName === 'clinical.check_drug_safety') {
    const drug = String(args.drug_name || 'osimertinib').toLowerCase();
    const url = `https://api.fda.gov/drug/label.json?search=openfda.generic_name:${encodeURIComponent(drug)}&limit=1`;
    try {
      const r = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(4500) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = await r.json();
      const rec = d.results?.[0];
      return {
        peer: peerId, did, tool: toolName, drug_name: drug,
        boxed_warning: String(rec?.boxed_warning?.[0] || 'No boxed warning listed').slice(0, 240),
        data_source: rec ? 'openfda-label-live' : 'upstream_unavailable',
        provenance_url: url,
      };
    } catch (err) {
      return { peer: peerId, did, tool: toolName, data_source: 'upstream_unavailable', error: err instanceof Error ? err.message : String(err) };
    }
  }
  if (toolName === 'nanda.resolve_agent_facts') {
    const domain = String(args.network_id || 'openagenticweb.org');
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=TXT`;
    try {
      const r = await fetch(url, { headers: { Accept: 'application/dns-json' }, signal: AbortSignal.timeout(4500) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = await r.json();
      return { peer: peerId, did, tool: toolName, domain, dns_status: d.Status, dnssec_ad: Boolean(d.AD), txt_count: (d.Answer || []).length, data_source: 'cloudflare-doh-live', provenance_url: url };
    } catch (err) {
      return { peer: peerId, did, tool: toolName, data_source: 'upstream_unavailable', error: err instanceof Error ? err.message : String(err) };
    }
  }
  if (toolName === 'climate.verify_budget') {
    const co2Kg = Number(args.co2_kg ?? 0);
    const capKg = Math.max(1, Number(args.cap_kg ?? 120));
    return { peer: peerId, did, tool: toolName, co2_kg: co2Kg, cap_kg: capKg, within_carbon_cap: co2Kg <= capKg, utilization_pct: Number(((co2Kg / capKg) * 100).toFixed(1)), data_source: 'deterministic-carbon-accounting' };
  }
  if (toolName === 'compute.audit_policy') {
    const lic = String(args.license || '').trim();
    const osi = ['Apache-2.0', 'MIT', 'BSD-3-Clause', 'MPL-2.0', 'GPL-3.0'].includes(lic);
    const jur = String(args.jurisdiction || '');
    return {
      peer: peerId, did, tool: toolName, spdx_license: lic || 'UNSPECIFIED', osi_approved: osi,
      gdpr_art28_ready: !jur.includes('$sly:') && /\b(eu|gdpr|eea)\b/i.test(jur),
      verdict: !lic || !osi ? 'UNVERIFIED_LICENSE' : 'COMPLIANT',
      data_source: 'deterministic-spdx-catalog',
    };
  }
  return { peer: peerId, did, tool: toolName, status: 'unsupported_tool', data_source: 'upstream_unavailable' };
}

function base64UrlToBytes(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

function extractA2aClinicalCondition(text) {
  const patterns = [
    [/\bnon[- ]small[- ]cell lung cancer\b|\bnsclc\b/i, 'non-small cell lung cancer'],
    [/\bsmall[- ]cell lung cancer\b|\bsclc\b/i, 'small cell lung cancer'],
    [/\blung cancer\b/i, 'lung cancer'],
    [/\bher2[- ]positive breast cancer\b/i, 'HER2-positive breast cancer'],
    [/\btriple[- ]negative breast cancer\b/i, 'triple negative breast cancer'],
    [/\bbreast cancer\b/i, 'breast cancer'],
    [/\btype\s*2\s*diabetes\b/i, 'type 2 diabetes'],
    [/\btype\s*1\s*diabetes\b/i, 'type 1 diabetes'],
    [/\bchronic myeloid leukemia\b|\bcml\b/i, 'chronic myeloid leukemia'],
    [/\bchronic lymphocytic leukemia\b|\bcll\b/i, 'chronic lymphocytic leukemia'],
    [/\bacute myeloid leukemia\b|\baml\b/i, 'acute myeloid leukemia'],
    [/\bpediatric brain tumor\b/i, 'pediatric brain tumor'],
    [/\bglioblastoma\b/i, 'glioblastoma'],
    [/\bmelanoma\b/i, 'melanoma'],
    [/\bpancreatic cancer\b/i, 'pancreatic cancer'],
  ];
  for (const [re, canonical] of patterns) {
    if (re.test(text)) return canonical;
  }
  const m = text.match(/(?:trials?\s+(?:for|in)\s+)([a-zA-Z0-9\s-]{3,40}?)(?:\s+(?:and|with|using|,|\.)|$)/i);
  const candidate = m?.[1]?.trim();
  if (candidate && /\b(cancer|carcinoma|sarcoma|lymphoma|leukemia|melanoma|tumor|diabetes|disease|syndrome|disorder)\b/i.test(candidate)) {
    return candidate;
  }
  return null;
}

async function createPeerServer(peer, hubOrigin) {
  const rootIdentity = await mintOriginRootIdentity(peer.origin);
  const rawPeerRuntimeHtml = readFileSync(path.join(PUBLIC_DIR, 'peer-runtime.html'), 'utf8');
  const pendingAttestNonces = new Map();
  const a2aTasks = new Map();
  const peerRuntimeJs = readFileSync(path.join(PUBLIC_DIR, 'federation', 'peer-agent-runtime.js'), 'utf8');
  const peerIndexHtml = readFileSync(path.join(peer.dir, 'index.html'), 'utf8').replace(
    '../peer-agent-runtime.js',
    './peer-agent-runtime.js',
  );
  const agentNetwork = JSON.parse(readFileSync(path.join(peer.dir, 'agent-network.json'), 'utf8'));
  const declaredTools = (agentNetwork.agents ?? []).flatMap((a) => a.tools ?? []);
  const mcpSessions = new Set();

  const didDocument = JSON.stringify(
    {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/jws-2020/v1'],
      id: rootIdentity.did,
      verificationMethod: [
        {
          id: `${rootIdentity.did}#origin-key-1`,
          type: 'JsonWebKey2020',
          controller: rootIdentity.did,
          publicKeyJwk: rootIdentity.publicKeyJwk,
        },
      ],
      assertionMethod: [`${rootIdentity.did}#origin-key-1`],
      authentication: [`${rootIdentity.did}#origin-key-1`],
    },
    null,
    2,
  );

  const a2aAgentCard = JSON.stringify(
    {
      name: agentNetwork.name,
      description: agentNetwork.description,
      url: `${peer.origin}/a2a`,
      version: '1.0.0',
      protocolVersion: '0.2.5',
      capabilities: { streaming: false, pushNotifications: false },
      skills: declaredTools.map((t) => ({
        id: t.name,
        name: t.name,
        description: t.description,
      })),
    },
    null,
    2,
  );

  const linksPayload = JSON.stringify(
    {
      protocol: 'nsdeploy-link/v1',
      peer_id: peer.id,
      origin: peer.origin,
      did: rootIdentity.did,
      did_document_url: `${peer.origin}/.well-known/did.json`,
      a2a_agent_card_url: `${peer.origin}/.well-known/agent.json`,
      a2a_endpoint_url: `${peer.origin}/a2a`,
      mcp_endpoint_url: `${peer.origin}/mcp`,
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
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept, X-OAW-Signature, X-OAW-Origin, X-OAW-Attest-Token, Mcp-Session-Id',
    'Access-Control-Expose-Headers': 'Access-Control-Allow-Origin, Cross-Origin-Resource-Policy, X-OAW-Peer-Origin, Mcp-Session-Id',
    'Cross-Origin-Resource-Policy': 'cross-origin',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-OAW-Peer-Origin': peer.origin,
  };

  const server = http.createServer(async (req, res) => {
    const reqPath = (req.url ?? '/').split('?')[0];
    const reqOrigin = String(req.headers.origin ?? '');
    const attestCorsHeaders = {
      ...baseHeaders,
      // NEVER use wildcard '*' on the signing attestation endpoint! Allow only peer's own origin or opaque sandbox ('null')
      'Access-Control-Allow-Origin': reqOrigin === peer.origin || reqOrigin === 'null' ? reqOrigin : peer.origin,
    };

    if (req.method === 'OPTIONS') {
      if (reqPath === '/oaw/attest-session') {
        res.writeHead(204, { ...attestCorsHeaders, 'Access-Control-Allow-Methods': 'POST, OPTIONS' });
      } else if (reqPath === '/mcp') {
        res.writeHead(204, { ...baseHeaders, 'Access-Control-Allow-Methods': 'POST, OPTIONS' });
      } else {
        res.writeHead(204, baseHeaders);
      }
      res.end();
      return;
    }

    if (reqPath === '/.well-known/did.json') {
      res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
      res.end(didDocument);
      return;
    }

    if (reqPath === '/.well-known/agent.json') {
      res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
      res.end(a2aAgentCard);
      return;
    }

    // Cryptographically sign ONLY this peer origin's own sandboxed iframe session key
    // Requires non-empty allowlisted Origin + single-use 30s server-issued nonce (consumed on first use!)
    if (reqPath === '/oaw/attest-session' && req.method === 'POST') {
      const providedToken = String(req.headers['x-oaw-attest-token'] ?? '');
      const expiresAt = pendingAttestNonces.get(providedToken);
      const tokenValid = Boolean(providedToken && expiresAt && Date.now() <= expiresAt);
      const originAllowed = Boolean(reqOrigin) && (reqOrigin === peer.origin || (reqOrigin === 'null' && tokenValid));
      const strictCors = {
        ...baseHeaders,
        'Access-Control-Allow-Origin': originAllowed ? reqOrigin : peer.origin,
      };
      if (!originAllowed || !tokenValid) {
        res.writeHead(403, { ...strictCors, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'INVALID_OR_EXPIRED_ATTESTATION_NONCE_OR_ORIGIN' }));
        return;
      }
      // Single-use nonce: consume immediately so replays always fail!
      pendingAttestNonces.delete(providedToken);
      try {
        const body = await readJsonBody(req);
        const sessionJwk = body.sessionPublicKeyJwk;
        const sessionThumbprint = String(body.sessionThumbprint ?? '');
        const peerIdClaim = String(body.peerId ?? peer.id);
        const nonceSignature = String(body.nonceSignature ?? '');

        // Cryptographic Proof-of-Possession: caller MUST sign the single-use nonce with its session privateKey!
        if (!sessionJwk || !nonceSignature || !sessionThumbprint) {
          res.writeHead(403, { ...strictCors, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'MISSING_NONCE_POP_SIGNATURE' }));
          return;
        }
        const verifyKey = await globalThis.crypto.subtle.importKey(
          'jwk',
          sessionJwk,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify'],
        );
        const popMaterial = canonicalJson({ nonce: providedToken, peerId: peerIdClaim, sessionThumbprint });
        const popOk = await globalThis.crypto.subtle.verify(
          { name: 'ECDSA', hash: 'SHA-256' },
          verifyKey,
          base64UrlToBytes(nonceSignature),
          encoder.encode(popMaterial),
        );
        if (!popOk) {
          res.writeHead(403, { ...strictCors, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'INVALID_NONCE_POP_SIGNATURE' }));
          return;
        }

        const now = Date.now();
        const attestationCore = {
          did: rootIdentity.did,
          peerId: peerIdClaim,
          sessionThumbprint,
          sessionPublicKeyJwk: sessionJwk,
          issuedAt: new Date(now).toISOString(),
          expiresAt: new Date(now + 3_600_000).toISOString(),
          rootKeyThumbprint: rootIdentity.thumbprint,
        };
        const sigBuf = await globalThis.crypto.subtle.sign(
          { name: 'ECDSA', hash: 'SHA-256' },
          rootIdentity.keyPair.privateKey,
          encoder.encode(canonicalJson(attestationCore)),
        );
        res.writeHead(200, { ...strictCors, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ...attestationCore, signature: bytesToBase64Url(new Uint8Array(sigBuf)) }));
      } catch (err) {
        res.writeHead(400, { ...strictCors, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
      }
      return;
    }

    // MCP Streamable HTTP: GET /mcp is not supported as SSE stream -> 405 Method Not Allowed with Allow: POST, OPTIONS
    if (reqPath === '/mcp' && req.method !== 'POST') {
      res.writeHead(405, {
        ...baseHeaders,
        Allow: 'POST, OPTIONS',
        'Content-Type': 'application/json; charset=utf-8',
      });
      res.end(JSON.stringify({ error: 'METHOD_NOT_ALLOWED', allow: ['POST', 'OPTIONS'] }));
      return;
    }

    // Real MCP Streamable HTTP endpoint (initialize, notifications/initialized, strict Mcp-Session-Id on tools/list & live tools/call)
    if (reqPath === '/mcp' && req.method === 'POST') {
      try {
        const rpc = await readJsonBody(req);
        const rpcId = rpc.id ?? 1;
        const incomingSession = String(req.headers['mcp-session-id'] ?? '').trim();

        if (rpc.method === 'initialize') {
          const sessionId = `mcp_${peer.id}_${bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8)))}`;
          mcpSessions.add(sessionId);
          res.writeHead(200, {
            ...baseHeaders,
            'Content-Type': 'application/json; charset=utf-8',
            'Mcp-Session-Id': sessionId,
          });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpcId,
              result: {
                protocolVersion: '2025-03-26',
                capabilities: { tools: {} },
                serverInfo: { name: agentNetwork.name, version: '1.0.0' },
              },
            }),
          );
          return;
        }

        // Strict MCP Streamable HTTP session enforcement for all post-initialize methods
        if (!incomingSession) {
          res.writeHead(400, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcId, error: { code: -32000, message: 'MISSING_MCP_SESSION_ID: Call initialize first and pass Mcp-Session-Id header.' } }));
          return;
        }
        if (!mcpSessions.has(incomingSession)) {
          res.writeHead(401, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcId, error: { code: -32001, message: 'INVALID_MCP_SESSION_ID: Unknown or expired Mcp-Session-Id.' } }));
          return;
        }

        if (rpc.method === 'notifications/initialized') {
          res.writeHead(202, baseHeaders);
          res.end();
          return;
        }
        if (rpc.method === 'tools/list') {
          res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8', 'Mcp-Session-Id': incomingSession });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpcId,
              result: {
                tools: declaredTools.map((t) => ({
                  name: t.name,
                  description: t.description,
                  inputSchema: t.input_schema,
                })),
              },
            }),
          );
          return;
        }
        if (rpc.method === 'tools/call') {
          const toolName = String(rpc.params?.name ?? '');
          const matched = declaredTools.find((t) => t.name === toolName);
          if (!matched) {
            res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8', 'Mcp-Session-Id': incomingSession });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcId, error: { code: -32601, message: `Unknown MCP tool "${toolName}"` } }));
            return;
          }
          const executionResult = await executeLiveMcpOrA2aTool(peer.id, rootIdentity.did, toolName, rpc.params?.arguments ?? {});
          res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8', 'Mcp-Session-Id': incomingSession });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpcId,
              result: {
                content: [{ type: 'text', text: JSON.stringify(executionResult) }],
                structuredContent: executionResult,
              },
            }),
          );
          return;
        }
        res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcId, error: { code: -32601, message: `Unsupported MCP method "${rpc.method}"` } }));
      } catch (err) {
        res.writeHead(400, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32700, message: err instanceof Error ? err.message : String(err) } }));
      }
      return;
    }

    // Real A2A JSON-RPC 2.0 endpoint (`message/send` + `tasks/get`) wired to `/.well-known/agent.json`
    if (reqPath === '/a2a' && req.method === 'POST') {
      try {
        const rpc = await readJsonBody(req);
        const rpcId = rpc.id ?? 1;
        if (rpc.method === 'tasks/get') {
          const taskId = String(rpc.params?.id ?? '');
          const stored = a2aTasks.get(taskId);
          res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
          if (!stored) {
            res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcId, error: { code: -32001, message: `Task "${taskId}" not found.` } }));
          } else {
            res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcId, result: stored }));
          }
          return;
        }
        if (rpc.method === 'message/send') {
          const parts = rpc.params?.message?.parts ?? [];
          const textPart = parts.find((p) => p?.kind === 'text' || typeof p?.text === 'string');
          const userText = String(textPart?.text ?? '').trim();
          const firstTool = declaredTools[0]?.name ?? '';
          let args = null;
          if (firstTool === 'clinical.search_trials') {
            const cond = extractA2aClinicalCondition(userText);
            if (cond) args = { condition: cond, page_size: 2 };
          } else if (firstTool === 'nanda.resolve_agent_facts') {
            const domMatch = userText.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/i);
            if (domMatch) args = { network_id: domMatch[1] };
          } else {
            const co2Match = userText.match(/(\d+(?:\.\d+)?)\s*kg/i);
            const capMatch = userText.match(/(?:cap|under|limit)\s*(\d+(?:\.\d+)?)\s*kg/i);
            if (co2Match && capMatch) {
              args = { co2_kg: Number(co2Match[1]), cap_kg: Number(capMatch[1]) };
            }
          }
          if (!args) {
            const taskId = `task_${peer.id}_${bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(6)))}`;
            const rejectedTask = {
              id: taskId,
              status: {
                state: 'input-required',
                timestamp: new Date().toISOString(),
                message: `Insufficient structured parameters in "${userText.slice(0, 60)}" for ${firstTool}. Refusing to assume defaults.`,
              },
              artifacts: [],
            };
            a2aTasks.set(taskId, rejectedTask);
            res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcId, result: rejectedTask }));
            return;
          }
          const execResult = await executeLiveMcpOrA2aTool(peer.id, rootIdentity.did, firstTool, args);
          const taskId = `task_${peer.id}_${bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(6)))}`;
          const taskRecord = {
            id: taskId,
            status: { state: 'completed', timestamp: new Date().toISOString() },
            artifacts: [
              {
                name: `${peer.id}:${firstTool}`,
                parts: [{ kind: 'data', data: execResult }],
              },
            ],
          };
          a2aTasks.set(taskId, taskRecord);
          res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcId, result: taskRecord }));
          return;
        }
        res.writeHead(200, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcId, error: { code: -32601, message: `Unsupported A2A method "${rpc.method}"` } }));
      } catch (err) {
        res.writeHead(400, { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32700, message: err instanceof Error ? err.message : String(err) } }));
      }
      return;
    }

    if (reqPath === '/peer-runtime.html') {
      // Mint a fresh single-use 30-second attestation nonce for this specific iframe mount
      // STRICT SAME-ORIGIN CORS (NEVER wildcard '*') so external sites CANNOT fetch & scrape the nonce!
      const singleUseNonce = bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
      pendingAttestNonces.set(singleUseNonce, Date.now() + 30_000);
      const htmlWithNonce = rawPeerRuntimeHtml.replace(
        '</head>',
        `<script>window.__OAW_ATTEST_TOKEN__=${JSON.stringify(singleUseNonce)};</script></head>`,
      );
      res.writeHead(200, {
        ...baseHeaders,
        'Access-Control-Allow-Origin': peer.origin,
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(htmlWithNonce);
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

  return { server, rootIdentity };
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
  const peerRootKeys = {};
  for (const peer of MULTI_ORIGIN_TOPOLOGY.peers) {
    const port = options.peerPorts?.[peer.id] ?? peer.port;
    const origin = `http://127.0.0.1:${port}`;
    const { server: peerServer, rootIdentity } = await createPeerServer({ ...peer, port, origin }, hubOrigin);
    await listen(peerServer, port);
    servers.push(peerServer);
    peerOrigins[peer.id] = origin;
    peerRootKeys[peer.id] = { did: rootIdentity.did, thumbprint: rootIdentity.thumbprint, publicKeyJwk: rootIdentity.publicKeyJwk };
  }

  return {
    hubOrigin,
    peerOrigins,
    peerRootKeys,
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
  console.log('\nVeritas Mesh — 4-Origin Real Cross-Origin Federation Cluster ONLINE (did:web + MCP + A2A):');
  console.log(`  [HUB]      ${cluster.hubOrigin}  (Veritas Hub · X-Frame-Options: DENY)`);
  console.log(`  [PEER 1]   ${cluster.peerOrigins['clinical-trials']}  (did:web=${cluster.peerRootKeys['clinical-trials'].thumbprint.slice(0, 12)}… · /mcp)`);
  console.log(`  [PEER 2]   ${cluster.peerOrigins['nanda-registry']}  (did:web=${cluster.peerRootKeys['nanda-registry'].thumbprint.slice(0, 12)}… · /mcp)`);
  console.log(`  [PEER 3]   ${cluster.peerOrigins['climate-compute']}  (did:web=${cluster.peerRootKeys['climate-compute'].thumbprint.slice(0, 12)}… · /mcp)`);
  console.log('\nPress Ctrl+C to stop all 4 HTTP origins.\n');

  const shutdown = async () => {
    await cluster.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
