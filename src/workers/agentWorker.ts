/// <reference lib="webworker" />
import { IsolatedPeerWorkerRuntime, type WorkerRequest } from './workerCore';

const runtime = new IsolatedPeerWorkerRuntime();

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const response = await runtime.handleMessage(event.data);
  self.postMessage(response);
};
