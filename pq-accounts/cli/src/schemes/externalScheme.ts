import type { PqSignatureScheme } from "./types.js";
import { ExternalCommandStarknetSigner, runExternalSigner } from "./externalSigner.js";

export type ExternalSchemeOptions = {
  key: string;
  label?: string;
  accountContract?: string;
  signatureFelts?: number | "variable";
  publicKeyFelts?: number | "variable";
  description?: string;
  arrayPublicKey?: boolean;
  /** A stateful scheme: raw hash signing is disabled and messages use `sign-message`. */
  stateful?: boolean;
};

export function createExternalScheme(options: ExternalSchemeOptions): PqSignatureScheme {
  const key = options.key;
  return {
    key,
    label: options.label ?? key,
    accountContract: options.accountContract ?? key,
    signatureFelts: options.signatureFelts ?? "variable",
    publicKeyFelts: options.publicKeyFelts ?? "variable",
    description: options.description ?? "Delegates signing to an external command that speaks the pq-verifiers signer JSON protocol.",
    signerKinds: ["external-command"],
    stateful: options.stateful ?? false,
    async publicKey(input) {
      const result = await runExternalSigner(input.signer, {
        scheme: key,
        action: "public-key",
        payload: {}
      });
      if (!result.publicKey) {
        throw new Error("external signer response must include a publicKey array.");
      }
      return result.publicKey;
    },
    constructorCalldata(publicKey) {
      return options.arrayPublicKey ? [`0x${publicKey.length.toString(16)}`, ...publicKey] : publicKey;
    },
    async signHash(input) {
      if (options.stateful) {
        throw new Error(
          `raw hash signing is disabled for the stateful scheme ${key}: it would spend a one-time key ` +
            "on a message the account never sees. Send transactions with execute, and sign off-chain " +
            "messages with sign-message."
        );
      }
      const result = await runExternalSigner(input.signer, {
        scheme: key,
        action: "sign-hash",
        payload: { hash: input.hash }
      });
      if (!result.signature) {
        throw new Error("external signer response must include a signature array.");
      }
      return result.signature;
    },
    ...(options.stateful
      ? {
          async signMessage(input: { hash: string; signer: import("./types.js").SignerMaterial; accountAddress: string }) {
            const result = await runExternalSigner(input.signer, {
              scheme: key,
              action: "sign-message",
              payload: { hash: input.hash, address: input.accountAddress }
            });
            if (!result.signature) {
              throw new Error("external signer response must include a signature array.");
            }
            return result.signature;
          }
        }
      : {}),
    async createStarknetSigner(input) {
      return new ExternalCommandStarknetSigner(key, input);
    }
  };
}
