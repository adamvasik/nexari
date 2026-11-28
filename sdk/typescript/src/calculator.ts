import type { FarmingEstimate, Network } from "./types.ts";

export const NEXA_PER_NEX = 100_000_000n;
export const INITIAL_SUBSIDY_NEXA = 25n * NEXA_PER_NEX;
export const TAIL_EMISSION_NEXA = NEXA_PER_NEX;

const TARGET_BLOCK_TIME_SECS: Record<Network, number> = {
  mainnet: 20,
  testnet: 20,
  devnet: 10,
  regtest: 5,
};

const HALVING_INTERVALS: Record<Network, bigint> = {
  mainnet: 3_153_600n,
  testnet: 3_153_600n,
  devnet: 100_000n,
  regtest: 150n,
};

export function nexaToNex(nexa: bigint): string {
  const negative = nexa < 0n;
  const abs = negative ? -nexa : nexa;
  const whole = abs / NEXA_PER_NEX;
  const frac = (abs % NEXA_PER_NEX).toString().padStart(8, "0");
  return `${negative ? "-" : ""}${whole}.${frac}`;
}

export function nexToNexa(nex: string): bigint {
  const trimmed = nex.trim();
  if (!/^\d+(\.\d{1,8})?$/.test(trimmed)) {
    throw new Error(`Invalid NEX amount '${nex}' (expected decimal with up to 8 places)`);
  }
  const [wholePart, fracPart = ""] = trimmed.split(".");
  const whole = BigInt(wholePart) * NEXA_PER_NEX;
  const frac = BigInt(fracPart.padEnd(8, "0"));
  return whole + frac;
}

export function blockSubsidyNexa(height: bigint, network: Network = "mainnet"): bigint {
  if (height < 0n) {
    throw new Error("height must be non-negative");
  }
  const interval = HALVING_INTERVALS[network];
  const halvings = height / interval;
  if (halvings >= 64n) {
    return TAIL_EMISSION_NEXA;
  }
  const decayed = INITIAL_SUBSIDY_NEXA >> halvings;
  return decayed > TAIL_EMISSION_NEXA ? decayed : TAIL_EMISSION_NEXA;
}

export function estimateFarmingRewards(params: {
  plotTib: number;
  netspaceTib: number;
  commitmentMultiplier?: number;
  height?: bigint;
  network?: Network;
}): FarmingEstimate {
  const network = params.network ?? "mainnet";
  const mult = Math.min(Math.max(params.commitmentMultiplier ?? 1.0, 1.0), 3.0);
  const safePlot = Math.max(params.plotTib, 0);
  const effectiveTib = safePlot * mult;
  const safeNetspace = Math.max(params.netspaceTib, effectiveTib, 1e-6);

  const blocksPerDay = 86_400 / TARGET_BLOCK_TIME_SECS[network];
  const subsidyNex = Number(blockSubsidyNexa(params.height ?? 0n, network)) / Number(NEXA_PER_NEX);
  const expectedBlocksPerDay = blocksPerDay * (effectiveTib / safeNetspace);
  const expectedDailyNex = expectedBlocksPerDay * subsidyNex;

  return {
    network,
    plotTib: safePlot,
    effectiveTib,
    netspaceTib: safeNetspace,
    blockRewardNex: subsidyNex,
    expectedBlocksPerDay,
    expectedDailyNex,
    expectedMonthlyNex: expectedDailyNex * 30,
    expectedTimeToWinSecs: expectedBlocksPerDay > 0 ? 86_400 / expectedBlocksPerDay : null,
  };
}
