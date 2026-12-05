import type { PeerExecutionTransport } from './schema';
import { IsolatedPeerWorkerRuntime, type WorkerRequest, type WorkerResponse } from '../workers/workerCore';

export interface PeerTransport {
  peerId: string;
  transport: PeerExecutionTransport;
  isRealBrowserSandbox: boolean;
  send: (req: WorkerRequest) => Promise<WorkerResponse>;
  terminate: () => void;
}

export function createInProcessTransport(peerId: string): PeerTransport {
  const localRuntime = new IsolatedPeerWorkerRuntime();
  return {
    peerId,
    transport: 'web-worker',
    isRealBrowserSandbox: false,
    send: (req: WorkerRequest) => localRuntime.handleMessage(req),
    terminate: () => {},
  };
}

export function createWebWorkerTransport(peerId: string, forceInProcess = false): PeerTransport {
  const canUseRealWorker = !forceInProcess && typeof Worker !== 'undefined' && typeof window !== 'undefined';

  if (canUseRealWorker) {
    try {
      const worker = new Worker(new URL('../workers/agentWorker.ts', import.meta.url), {
        type: 'module',
      });
      const pending = new Map<
        string,
        { resolve: (res: WorkerResponse) => void; timer: ReturnType<typeof setTimeout> }
      >();

      worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
        const entry = pending.get(event.data.requestId);
        if (entry) {
          clearTimeout(entry.timer);
          pending.delete(event.data.requestId);
          entry.resolve(event.data);
        }
      };

      worker.onerror = (err) => {
        for (const [reqId, entry] of pending.entries()) {
          clearTimeout(entry.timer);
          pending.delete(reqId);
          entry.resolve({
            requestId: reqId,
            ok: false,
            type: 'ERROR',
            error: `Web Worker fault: ${err.message || 'module load error'}`,
          });
        }
      };

      return {
        peerId,
        transport: 'web-worker',
        isRealBrowserSandbox: true,
        send: (req: WorkerRequest) =>
          new Promise<WorkerResponse>((resolve) => {
            const timeoutMs = req.type === 'INIT' ? 2500 : 9000;
            const timer = setTimeout(() => {
              pending.delete(req.requestId);
              resolve({
                requestId: req.requestId,
                ok: false,
                type: 'ERROR',
                error: `Worker ${req.type} timeout (${timeoutMs}ms)`,
              });
            }, timeoutMs);
            pending.set(req.requestId, { resolve, timer });
            worker.postMessage(req);
          }),
        terminate: () => {
          for (const entry of pending.values()) clearTimeout(entry.timer);
          pending.clear();
          worker.terminate();
        },
      };
    } catch {
      return createInProcessTransport(peerId);
    }
  }

  return createInProcessTransport(peerId);
}

/**
 * Sandboxed Cross-Origin Iframe Transport (`sandbox="allow-scripts"`) + MessageChannel.
 * Omitting `allow-same-origin` isolates the peer inside an opaque `null` origin.
 */
export async function createSandboxedIframeTransport(
  peerId: string,
  siteUrl: string,
): Promise<PeerTransport> {
  if (typeof document === 'undefined' || typeof window === 'undefined') {
    return createInProcessTransport(peerId);
  }

  const iframe = document.createElement('iframe');
  iframe.setAttribute('sandbox', 'allow-scripts');
  iframe.style.display = 'none';
  iframe.setAttribute('data-oaw-peer', peerId);
  iframe.src = siteUrl;

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      window.removeEventListener('message', onReady);
      iframe.remove();
      reject(new Error(`Timed out booting sandboxed iframe for ${peerId}`));
    }, 4000);

    const onReady = (ev: MessageEvent) => {
      const d = ev.data as Record<string, unknown> | undefined;
      if (d?.type === 'OAW_IFRAME_READY' && d.peerId === peerId) {
        clearTimeout(timer);
        window.removeEventListener('message', onReady);
        resolve();
      }
    };
    window.addEventListener('message', onReady);
    document.body.appendChild(iframe);
  });

  return {
    peerId,
    transport: 'iframe-sandbox',
    isRealBrowserSandbox: true,
    send: (req: WorkerRequest) =>
      new Promise<WorkerResponse>((resolve) => {
        const channel = new MessageChannel();
        const timer = setTimeout(() => {
          channel.port1.close();
          resolve({
            requestId: req.requestId,
            ok: false,
            type: 'ERROR',
            error: `Sandboxed iframe RPC timeout for ${peerId}`,
          });
        }, 7000);

        channel.port1.onmessage = (ev: MessageEvent<WorkerResponse>) => {
          clearTimeout(timer);
          channel.port1.close();
          resolve(ev.data);
        };

        iframe.contentWindow?.postMessage(req, '*', [channel.port2]);
      }),
    terminate: () => {
      iframe.remove();
    },
  };
}

export function resolveMultiOriginUrl(peerId: string, fallbackPath: string): string {
  const env = (import.meta as unknown as { env?: Record<string, string | undefined> }).env ?? {};
  const originMap: Record<string, string | undefined> = {
    'nanda-registry': env.VITE_PEER_NANDA_ORIGIN,
    'clinical-trials': env.VITE_PEER_CLINICAL_ORIGIN,
    'climate-compute': env.VITE_PEER_CLIMATE_COMPUTE_ORIGIN,
  };
  const customOrigin = originMap[peerId]?.trim().replace(/\/+$/, '');
  if (!customOrigin) return fallbackPath;
  const filename = fallbackPath.split('/').pop() ?? 'agent-network.json';
  return `${customOrigin}/${filename}`;
}
