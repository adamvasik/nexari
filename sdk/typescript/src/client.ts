import type {
  RpcBlockResponse,
  RpcBlockTemplate,
  RpcChainInfo,
  RpcMiningInfo,
  RpcTxResponse,
  RpcUtxoItem,
  RpcVdfStatus,
  RpcVdfSubmission,
} from "./types.ts";

interface JsonRpcEnvelope<T> {
  jsonrpc: string;
  result?: T;
  error?: { code: number; message: string };
  id: number;
}

export class NexariRpcError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(`Nexari JSON-RPC error (${code}): ${message}`);
    this.name = "NexariRpcError";
    this.code = code;
  }
}

export class NexariRpcClient {
  readonly endpoint: string;
  private nextId = 1;

  constructor(endpoint = "http://127.0.0.1:19332") {
    this.endpoint = endpoint.replace(/\/+$/, "");
  }

  wsUrl(): string {
    return `${this.endpoint.replace(/^http/, "ws")}/ws`;
  }

  async call<T>(method: string, params: unknown = {}): Promise<T> {
    const id = this.nextId++;
    const res = await fetch(this.endpoint, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method, params, id }),
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} calling ${method}`);
    }
    const payload = (await res.json()) as JsonRpcEnvelope<T>;
    if (payload.error) {
      throw new NexariRpcError(payload.error.code, payload.error.message);
    }
    return payload.result as T;
  }

  getChainInfo(): Promise<RpcChainInfo> {
    return this.call("nexari_getChainInfo", {});
  }

  getBlock(heightOrHash: number | string): Promise<RpcBlockResponse> {
    return typeof heightOrHash === "number"
      ? this.call("nexari_getBlock", { height: heightOrHash })
      : this.call("nexari_getBlock", { hash: heightOrHash });
  }

  getTransaction(txid: string): Promise<RpcTxResponse> {
    return this.call("nexari_getTransaction", { txid });
  }

  sendRawTransaction(hex: string): Promise<{ txid: string }> {
    return this.call("nexari_sendRawTransaction", { hex });
  }

  getUtxosByScript(scriptCommitmentHex: string): Promise<RpcUtxoItem[]> {
    return this.call("nexari_getUtxosByScript", {
      script_commitment: scriptCommitmentHex,
    });
  }

  getMiningInfo(): Promise<RpcMiningInfo> {
    return this.call("nexari_getMiningInfo", {});
  }

  getVdfProof(): Promise<RpcVdfStatus> {
    return this.call("nexari_getVdfProof", {});
  }

  submitVdfProof(submission: RpcVdfSubmission): Promise<{ accepted: boolean; height: number }> {
    return this.call("nexari_submitVdfProof", submission);
  }

  getBlockTemplate(): Promise<RpcBlockTemplate> {
    return this.call("nexari_getBlockTemplate", {});
  }

  submitBlock(hex: string): Promise<{ status: string; hash: string; height: number }> {
    return this.call("nexari_submitBlock", { hex });
  }
}
