import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import {
  NexariRpcClient,
  NexariRpcError,
  blockSubsidyNexa,
  estimateFarmingRewards,
  nexToNexa,
  nexaToNex,
} from "../src/index.ts";

test("amount conversion and NIP-002 emission parity", () => {
  assert.equal(nexToNexa("25.00000000"), 2_500_000_000n);
  assert.equal(nexaToNex(100_000_000n), "1.00000000");
  assert.equal(blockSubsidyNexa(0n, "mainnet"), 2_500_000_000n);
  assert.equal(blockSubsidyNexa(3_153_600n, "mainnet"), 1_250_000_000n);
  assert.equal(blockSubsidyNexa(100_000_000n, "mainnet"), 100_000_000n);

  const est = estimateFarmingRewards({
    plotTib: 10,
    netspaceTib: 1_000,
    commitmentMultiplier: 1.5,
    height: 0n,
    network: "mainnet",
  });
  assert.equal(est.effectiveTib, 15);
  assert.ok(Math.abs(est.expectedDailyNex - 1_620) < 1e-9);
});

test("NexariRpcClient executes typed RPC calls and maps errors", async () => {
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += String(chunk);
    });
    req.on("end", () => {
      const rpc = JSON.parse(body) as { method: string; id: number };
      res.setHeader("content-type", "application/json");
      if (rpc.method === "nexari_getChainInfo") {
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            result: {
              network: "regtest",
              height: 5,
              best_block_hash: "aa".repeat(32),
              base_target: 18446744073709,
              cumulative_work: "6",
              mempool_txs: 1,
              mempool_bytes: 210,
              utxo_count: 6,
              peer_count: 2,
            },
            id: rpc.id,
          }),
        );
      } else {
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            error: { code: -32601, message: "method not found" },
            id: rpc.id,
          }),
        );
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");

  try {
    const client = new NexariRpcClient(`http://127.0.0.1:${addr.port}`);
    assert.equal(client.wsUrl(), `ws://127.0.0.1:${addr.port}/ws`);

    const info = await client.getChainInfo();
    assert.equal(info.network, "regtest");
    assert.equal(info.height, 5);

    await assert.rejects(
      () => client.getBlock(999),
      (err: unknown) => err instanceof NexariRpcError && err.code === -32601,
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
