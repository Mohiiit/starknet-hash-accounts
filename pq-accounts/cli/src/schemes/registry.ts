import type { PqSignatureScheme } from "./types.js";
import { ecdsaStarkScheme } from "./ecdsaStark.js";
import { createExternalScheme } from "./externalScheme.js";

const falcon512Scheme = createExternalScheme({
  key: "falcon-512",
  label: "Falcon-512",
  accountContract: "Falcon512Account",
  signatureFelts: 60,
  publicKeyFelts: 29,
  arrayPublicKey: true,
  description: "Uses the Falcon-512 hint account. Signing is delegated to an external signer that returns the 60-felt hint signature layout."
});

const falcon512DirectScheme = createExternalScheme({
  key: "falcon-512-direct",
  label: "Falcon-512 direct",
  accountContract: "Falcon512DirectAccount",
  signatureFelts: 31,
  publicKeyFelts: 29,
  arrayPublicKey: true,
  description: "Uses the Falcon-512 direct account. Signing is delegated to an external signer that returns the 31-felt direct signature layout."
});

const falcon512ShakeScheme = createExternalScheme({
  key: "falcon-512-shake",
  label: "Falcon-512 SHAKE-256",
  accountContract: "Falcon512ShakeAccount",
  signatureFelts: 60,
  publicKeyFelts: 29,
  arrayPublicKey: true,
  description: "Uses the Falcon-512 SHAKE-256 account (standard FIPS hash-to-point). Signing is delegated to an external signer that returns the 60-felt hint signature layout."
});

const falcon512ShakeDirectScheme = createExternalScheme({
  key: "falcon-512-shake-direct",
  label: "Falcon-512 SHAKE-256 direct",
  accountContract: "Falcon512ShakeDirectAccount",
  signatureFelts: 31,
  publicKeyFelts: 29,
  arrayPublicKey: true,
  description: "Uses the Falcon-512 SHAKE-256 direct account (standard FIPS hash-to-point, no hint). Signing is delegated to an external signer that returns the 31-felt direct signature layout."
});

const falcon512PoseidonScheme = createExternalScheme({
  key: "falcon-512-poseidon",
  label: "Falcon-512 Poseidon",
  accountContract: "Falcon512PoseidonAccount",
  signatureFelts: 60,
  publicKeyFelts: 29,
  arrayPublicKey: true,
  description: "Uses the Falcon-512 Poseidon account (native hash-to-point). Signing is delegated to an external signer that returns the 60-felt hint signature layout."
});

const slhDsaBlake2s128sScheme = createExternalScheme({
  key: "slh-dsa-blake2s-128s",
  label: "SLH-DSA-128s BLAKE2s (non-standard)",
  accountContract: "SlhDsaBlake2s128sAccount",
  signatureFelts: 491,
  publicKeyFelts: 2,
  arrayPublicKey: true,
  description: "Uses the SLH-DSA-128s account with BLAKE2s in place of SHA-256 (NON-STANDARD). Signing is delegated to an external signer that returns the 491-felt signature."
});

const slhDsaSha2128sScheme = createExternalScheme({
  key: "slh-dsa-sha2-128s",
  label: "SLH-DSA-SHA2-128s",
  accountContract: "SlhDsaSha2128sAccount",
  signatureFelts: 491,
  publicKeyFelts: 2,
  arrayPublicKey: true,
  description: "Uses the standard FIPS 205 SLH-DSA-SHA2-128s account. Signing is delegated to an external signer that returns the 491-felt signature."
});

const ratchetBlake2sScheme = createExternalScheme({
  key: "ratchet-blake2s",
  label: "BLAKE2s ratchet (stateful hash-based, non-standard) with SLH-DSA-128s backup",
  accountContract: "RatchetBlake2sAccount",
  signatureFelts: 38,
  publicKeyFelts: 4,
  arrayPublicKey: false,
  stateful: true,
  description:
    "Uses the stateful BLAKE2s ratchet account: one WOTS+C one-time key per transaction, read from the account's " +
    "on-chain slot, with an SLH-DSA-128s BLAKE2s backup key that only rotates the ratchet and signs off-chain " +
    "messages. Needs the ratchet signer (pq-accounts/signers/ratchet-python), which keeps the per-slot key counter."
});

const builtInSchemes = new Map<string, PqSignatureScheme>([
  [ecdsaStarkScheme.key, ecdsaStarkScheme],
  ["ecdsa_stark", ecdsaStarkScheme],
  [falcon512Scheme.key, falcon512Scheme],
  ["falcon_512", falcon512Scheme],
  [falcon512DirectScheme.key, falcon512DirectScheme],
  ["falcon_512_direct", falcon512DirectScheme],
  [falcon512ShakeScheme.key, falcon512ShakeScheme],
  ["falcon_512_shake", falcon512ShakeScheme],
  [falcon512ShakeDirectScheme.key, falcon512ShakeDirectScheme],
  ["falcon_512_shake_direct", falcon512ShakeDirectScheme],
  [falcon512PoseidonScheme.key, falcon512PoseidonScheme],
  ["falcon_512_poseidon", falcon512PoseidonScheme],
  [slhDsaBlake2s128sScheme.key, slhDsaBlake2s128sScheme],
  [slhDsaSha2128sScheme.key, slhDsaSha2128sScheme],
  [ratchetBlake2sScheme.key, ratchetBlake2sScheme]
]);

export function listSchemes(): PqSignatureScheme[] {
  return [
    ecdsaStarkScheme,
    falcon512Scheme,
    falcon512DirectScheme,
    falcon512ShakeScheme,
    falcon512ShakeDirectScheme,
    falcon512PoseidonScheme,
    slhDsaBlake2s128sScheme,
    slhDsaSha2128sScheme,
    ratchetBlake2sScheme
  ];
}

export function resolveScheme(key: string, allowExternal: boolean): PqSignatureScheme {
  const normalized = key.trim();
  const builtIn = builtInSchemes.get(normalized);
  if (builtIn) {
    return builtIn;
  }
  if (allowExternal) {
    return createExternalScheme({ key: normalized });
  }
  throw new Error(`unknown scheme "${key}". Run "pq-accounts accounts" to list supported accounts.`);
}
