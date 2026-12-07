import { runExternalSigner } from "../schemes/externalSigner.js";
import type { Felt, PqSignatureScheme, SignerMaterial } from "../schemes/types.js";
import { executeCalls, type ExecuteResult } from "./execute.js";

/** Rotates a ratchet account with its backup key. The signer derives the next epoch's
 * identifier and slot-0 root from the epoch it reads on chain; the CLI only forwards them as
 * the calldata of the single `rotate_ratchet` self-call, and the signer signs that call with
 * the backup key only if the calldata is its own derivation. */
export async function ratchetRotate(params: {
  rpcUrl: string;
  scheme: PqSignatureScheme;
  signerMaterial: SignerMaterial;
  accountAddress: Felt;
}): Promise<ExecuteResult & { epoch: number; id: Felt; root: Felt }> {
  const next = (await runExternalSigner(params.signerMaterial, {
    scheme: params.scheme.key,
    action: "rotation-key",
    payload: { address: params.accountAddress }
  })) as unknown as { epoch: number; id: Felt; root: Felt };
  const result = await executeCalls({
    rpcUrl: params.rpcUrl,
    scheme: params.scheme,
    signerMaterial: params.signerMaterial,
    accountAddress: params.accountAddress,
    calls: [{ contractAddress: params.accountAddress, entrypoint: "rotate_ratchet", calldata: [next.id, next.root] }]
  });
  return { ...result, epoch: next.epoch, id: next.id, root: next.root };
}

/** The signer's view of a ratchet account: bound address, on-chain epoch and slot, and how
 * many of the slot's one-time keys it has already released. */
export async function ratchetStatus(params: {
  scheme: PqSignatureScheme;
  signerMaterial: SignerMaterial;
  accountAddress?: Felt;
}): Promise<unknown> {
  return runExternalSigner(params.signerMaterial, {
    scheme: params.scheme.key,
    action: "status",
    payload: { address: params.accountAddress }
  });
}
