import type { Account, Call, RpcProvider } from "starknet";
import type { Felt } from "../schemes/types.js";

/** L2 gas added to a SKIP_VALIDATE estimate for a ratchet signature. It covers the top of
 * the ratchet's validate gas band (crates/hss/README.md) and its signature calldata under
 * the sequencer's Sierra gas meter, and the same validation under starknet-devnet's
 * Cairo-steps meter, which charges more for it. It is a bound: v3 transactions pay for the
 * gas they use. */
export const RATCHET_VALIDATE_L2_GAS = 30_000_000n;
/** L2 gas added for a backup-key (SLH-DSA-128s) signature on a rotation, under either meter. */
export const BACKUP_VALIDATE_L2_GAS = 150_000_000n;
/** L1 data gas added for the one storage write that validation makes. */
export const VALIDATE_L1_DATA_GAS = 512n;
/** Bounds used when the node cannot estimate (devnet under Sierra gas tracking). */
export const FIXED_L2_GAS = 200_000_000n;
export const FIXED_L1_DATA_GAS = 5_000n;

type Bound = { max_amount: bigint; max_price_per_unit: bigint };
export type ResourceBounds = { l1_gas: Bound; l2_gas: Bound; l1_data_gas: Bound };
export type StatefulFee = { resourceBounds: ResourceBounds; source: "skip-validate-estimate" | "fixed" };

function bound(b: { max_amount: unknown; max_price_per_unit: unknown }): Bound {
  return { max_amount: BigInt(b.max_amount as string), max_price_per_unit: BigInt(b.max_price_per_unit as string) };
}

/** True when `calls` is the single `rotate_ratchet` self-call that the backup key signs. */
export function isRotation(accountAddress: Felt, calls: Call[]): boolean {
  return (
    calls.length === 1 &&
    BigInt(calls[0]!.contractAddress) === BigInt(accountAddress) &&
    calls[0]!.entrypoint === "rotate_ratchet"
  );
}

async function fixedBounds(provider: RpcProvider): Promise<ResourceBounds> {
  const block = (await provider.getBlockWithTxHashes("latest")) as unknown as Record<string, { price_in_fri: string }>;
  const price = (key: string) => BigInt(block[key]!.price_in_fri) * 2n;
  return {
    l1_gas: { max_amount: 0n, max_price_per_unit: price("l1_gas_price") },
    l2_gas: { max_amount: FIXED_L2_GAS, max_price_per_unit: price("l2_gas_price") },
    l1_data_gas: { max_amount: FIXED_L1_DATA_GAS, max_price_per_unit: price("l1_data_gas_price") }
  };
}

/** Resource bounds for a stateful account's transaction, obtained WITHOUT a signature: a
 * signed estimate would spend a one-time key. Runs a SKIP_VALIDATE estimate (Starknet.js
 * then never calls the signer) and adds the validation the estimate skipped. If the node
 * cannot estimate, falls back to fixed bounds at twice the latest block's gas prices. */
export async function statefulFee(params: {
  provider: RpcProvider;
  estimate: () => Promise<{ resourceBounds: unknown }>;
  backup: boolean;
}): Promise<StatefulFee> {
  try {
    const est = await params.estimate();
    const rb = est.resourceBounds as Record<string, { max_amount: unknown; max_price_per_unit: unknown }>;
    const l2 = bound(rb.l2_gas!);
    const l1Data = bound(rb.l1_data_gas!);
    return {
      source: "skip-validate-estimate",
      resourceBounds: {
        l1_gas: bound(rb.l1_gas!),
        l2_gas: {
          max_amount: l2.max_amount + (params.backup ? BACKUP_VALIDATE_L2_GAS : RATCHET_VALIDATE_L2_GAS),
          max_price_per_unit: l2.max_price_per_unit
        },
        l1_data_gas: { max_amount: l1Data.max_amount + VALIDATE_L1_DATA_GAS, max_price_per_unit: l1Data.max_price_per_unit }
      }
    };
  } catch {
    return { source: "fixed", resourceBounds: await fixedBounds(params.provider) };
  }
}

/** Invoke fee for a stateful account (see `statefulFee`). */
export async function statefulInvokeFee(
  provider: RpcProvider,
  account: Account,
  accountAddress: Felt,
  calls: Call[]
): Promise<StatefulFee> {
  return statefulFee({
    provider,
    estimate: () => account.estimateInvokeFee(calls, { skipValidate: true }),
    backup: isRotation(accountAddress, calls)
  });
}
