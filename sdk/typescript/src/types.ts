export type Network = "mainnet" | "testnet" | "devnet" | "regtest";

export interface RpcChainInfo {
  network: Network;
  height: number;
  best_block_hash: string;
  base_target: number;
  cumulative_work: string;
  mempool_txs: number;
  mempool_bytes: number;
  utxo_count: number;
  peer_count: number;
}

export interface RpcVdfSubmission {
  height: number;
  generation_signature: string;
  output_hex: string;
  proof_hex: string;
  iterations: number;
}

export interface BlockHeaderDto {
  version: number;
  height: number;
  timestamp: number;
  prev_block_hash: string;
  tx_merkle_root: string;
  witness_merkle_root: string;
  utxo_commitment: string;
  base_target: number;
  generation_signature: string;
  plot_id: string;
  plot_pubkey: number[];
  nonce: number;
  scoop: string;
  commitment_bps: number;
  vdf: {
    output: number[];
    proof: number[];
    iterations: number;
  };
  signature: string;
}

export interface RpcBlockResponse {
  hash: string;
  height: number;
  header: BlockHeaderDto;
  transactions_hex: string[];
}

export interface RpcTxResponse {
  txid: string;
  in_mempool: boolean;
  block_height: number | null;
  tx: unknown;
}

export interface RpcUtxoItem {
  txid: string;
  vout: number;
  value_nexa: number;
  script_commitment: string;
  height: number;
  is_coinbase: boolean;
}

export interface RpcMiningInfo {
  network: Network;
  height: number;
  prev_block_hash: string;
  prev_block_timestamp: number;
  generation_signature: string;
  scoop_index: number;
  base_target: number;
  vdf_iterations: number;
  target_block_time_secs: number;
  coinbase_subsidy_nexa: number;
  has_vdf_proof: boolean;
}

export interface RpcVdfStatus {
  ready: boolean;
  submission: RpcVdfSubmission | null;
}

export interface RpcBlockTemplate {
  mining_info: RpcMiningInfo;
  vdf: RpcVdfSubmission | null;
  transactions_hex: string[];
  total_fees_nexa: number;
}

export interface FarmingEstimate {
  network: Network;
  plotTib: number;
  effectiveTib: number;
  netspaceTib: number;
  blockRewardNex: number;
  expectedBlocksPerDay: number;
  expectedDailyNex: number;
  expectedMonthlyNex: number;
  expectedTimeToWinSecs: number | null;
}
