import type { Call } from "starknet";
import { createAccount, createProvider } from "../starknet.js";
import type { Felt, PqSignatureScheme, SignerMaterial } from "../schemes/types.js";
import { statefulInvokeFee, type StatefulFee } from "./stateful.js";

export type ExecuteResult = {
  transactionHash: Felt;
  /** For stateful schemes: how the resource bounds were obtained without a signature. */
  fee?: { source: StatefulFee["source"]; l2GasBound: string };
};

/** Sends an invoke transaction from a deployed account through the scheme's
 * signature adapter. Stateful schemes get unsigned (SKIP_VALIDATE) fee estimates, so the
 * signer is asked for exactly one signature: the one sent. */
export async function executeCalls(params: {
  rpcUrl: string;
  scheme: PqSignatureScheme;
  signerMaterial: SignerMaterial;
  accountAddress: Felt;
  calls: Call[];
  nonce?: Felt;
}): Promise<ExecuteResult> {
  const account = await createAccount({
    rpcUrl: params.rpcUrl,
    accountAddress: params.accountAddress,
    scheme: params.scheme,
    signer: await params.scheme.createStarknetSigner({ signer: params.signerMaterial })
  });
  if (params.scheme.stateful) {
    const fee = await statefulInvokeFee(createProvider(params.rpcUrl), account, params.accountAddress, params.calls);
    const response = await account.execute(params.calls, {
      nonce: params.nonce,
      resourceBounds: fee.resourceBounds
    });
    return {
      transactionHash: response.transaction_hash,
      fee: { source: fee.source, l2GasBound: fee.resourceBounds.l2_gas.max_amount.toString() }
    };
  }
  const response = await account.execute(params.calls, {
    nonce: params.nonce,
    // Fee estimation must run the verifier: the default SKIP_VALIDATE estimate would
    // under-provision l2 gas for validation-heavy accounts.
    skipValidate: false
  });
  return { transactionHash: response.transaction_hash };
}
