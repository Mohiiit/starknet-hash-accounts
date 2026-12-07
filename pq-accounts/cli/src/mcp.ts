#!/usr/bin/env node
// Local MCP server exposing the pq-accounts operations to LLM clients over stdio.
//
// Configuration is environment-only (set it in the MCP client's server config):
//   PQ_RPC                 JSON-RPC endpoint (default http://127.0.0.1:5050/rpc)
//   PQ_SCHEME              default scheme key (default falcon-512-shake)
//   PQ_FALCON_PY           falcon.py checkout, required for Falcon schemes
//   PQ_FALCON_KEY          Falcon key file (defaults to the committed INSECURE demo key)
//   PQ_PRIVATE_KEY         private key for ecdsa-stark
//   PQ_FUNDER_ADDRESS/_PRIVATE_KEY  funded account for declarations off-devnet
//   PQ_PYTHON              python executable for the bundled signer (default python3)
//   PQ_SIGNER_COMMAND      external signer for schemes without a bundled signer (e.g. SLH-DSA)
//   PQ_SIGNER_ARGS         its arguments, as a JSON array of strings
//
// Locked mode. When PQ_SCHEME is a stateful scheme (ratchet-blake2s), the server serves that
// one scheme against the one PQ_RPC endpoint: no tool takes a `scheme` or `rpc` argument, the
// raw `sign_hash` tool is not registered, `execute` refuses calls to the account itself, and
// the ratchet tools (`ratchet_status`, `ratchet_rotate`) are added. A model can then neither
// point the signer at another chain nor make it sign a hash it did not build from calls.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { createProvider } from "./starknet.js";
import { demoKeyPath, envSignerCommand, falconSignerMaterial, parseSignerOptions } from "./options.js";
import { listSchemes, resolveScheme } from "./schemes/registry.js";
import type { SignerMaterial } from "./schemes/types.js";
import { mint, predeployedAccounts, resolveFunder } from "./devnet.js";
import { ensureDeclared } from "./ops/declare.js";
import { computeAccountAddress, deployPqAccount } from "./ops/deployAccount.js";
import { executeCalls } from "./ops/execute.js";
import { accountStatus } from "./ops/status.js";
import { quickstart } from "./ops/quickstart.js";
import { ratchetRotate, ratchetStatus } from "./ops/ratchet.js";

const DEFAULT_RPC = process.env.PQ_RPC ?? "http://127.0.0.1:5050/rpc";
const DEFAULT_SCHEME = process.env.PQ_SCHEME ?? "falcon-512-shake";
/** A stateful default scheme locks the scheme and the RPC endpoint to the environment. */
const LOCKED = resolveScheme(DEFAULT_SCHEME, true).stateful === true;

/** Signing material from the PQ_* environment, per scheme family. */
function envSigner(schemeKey: string): SignerMaterial {
  if (schemeKey.startsWith("falcon") && process.env.PQ_FALCON_PY) {
    return falconSignerMaterial(process.env.PQ_FALCON_PY, process.env.PQ_FALCON_KEY ?? demoKeyPath());
  }
  const external = schemeKey.startsWith("ecdsa") ? undefined : envSignerCommand();
  return external ?? parseSignerOptions({});
}

function ok(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] };
}

function fail(error: unknown) {
  const message = error instanceof Error ? error.message : String(error);
  return { content: [{ type: "text" as const, text: message }], isError: true };
}

const rpcArg = z.string().url().optional().describe(`JSON-RPC endpoint (default ${DEFAULT_RPC})`);
const schemeArg = z.string().optional().describe(`scheme key (default ${DEFAULT_SCHEME})`);
/** The `rpc` and `scheme` arguments, absent in locked mode. */
const rpcShape: Record<string, typeof rpcArg> = LOCKED ? {} : { rpc: rpcArg };
const schemeShape: Record<string, typeof schemeArg> = LOCKED ? {} : { scheme: schemeArg };

type Overrides = { rpc?: string; scheme?: string };

/** The RPC endpoint of a call: the environment's in locked mode; otherwise the `rpc`
 * argument, which a stateful scheme refuses. */
function rpcOf(args: Overrides): string {
  if (LOCKED || !args.rpc) {
    return DEFAULT_RPC;
  }
  if (resolveScheme(args.scheme ?? DEFAULT_SCHEME, true).stateful) {
    throw new Error("a stateful scheme only uses the configured PQ_RPC endpoint; drop the rpc argument.");
  }
  return args.rpc;
}

function schemeOf(args: Overrides) {
  return resolveScheme(LOCKED ? DEFAULT_SCHEME : (args.scheme ?? DEFAULT_SCHEME), true);
}

const server = new McpServer({ name: "pq-accounts", version: "0.1.0" });

server.registerTool(
  "list_schemes",
  {
    description:
      "List the post-quantum account schemes: keys, account contracts, and signature/public-key felt layouts."
  },
  async () => ok(listSchemes().map(({ key, label, accountContract, signatureFelts, publicKeyFelts }) => ({
    key,
    label,
    accountContract,
    signatureFelts,
    publicKeyFelts
  })))
);

server.registerTool(
  "account_status",
  {
    description: "Report deployment state, class hash, nonce, and STRK balance of an account address.",
    inputSchema: { address: z.string().describe("account address"), ...rpcShape }
  },
  async (args: Overrides & { address: string }) => {
    try {
      return ok(await accountStatus(createProvider(rpcOf(args)), args.address));
    } catch (error) {
      return fail(error);
    }
  }
);

server.registerTool(
  "declare",
  {
    description:
      "Declare a scheme's account class with a funded account (devnet predeployed funder by default). Idempotent.",
    inputSchema: { ...schemeShape, ...rpcShape }
  },
  async (args: Overrides) => {
    try {
      const rpcUrl = rpcOf(args);
      const resolved = schemeOf(args);
      const funder = await resolveFunder(rpcUrl);
      return ok(
        await ensureDeclared({
          provider: createProvider(rpcUrl),
          funderAddress: funder.address,
          funderPrivateKey: funder.privateKey,
          contractName: resolved.accountContract
        })
      );
    } catch (error) {
      return fail(error);
    }
  }
);

server.registerTool(
  "deploy_account",
  {
    description:
      "Deploy a post-quantum account: derives the address from the configured signer's public key, " +
      "declares the class and prefunds via devnet mint when needed, then sends the deploy-account " +
      "transaction (validated on-chain by the scheme's verifier).",
    inputSchema: {
      ...schemeShape,
      salt: z.string().optional().describe("deployment salt (default: random)"),
      ...rpcShape
    }
  },
  async (args: Overrides & { salt?: string }) => {
    try {
      const salt = args.salt;
      const rpcUrl = rpcOf(args);
      const resolved = schemeOf(args);
      const material = envSigner(resolved.key);
      const provider = createProvider(rpcUrl);
      const funder = await resolveFunder(rpcUrl);
      const declared = await ensureDeclared({
        provider,
        funderAddress: funder.address,
        funderPrivateKey: funder.privateKey,
        contractName: resolved.accountContract
      });
      const constructorCalldata = resolved.constructorCalldata(
        await resolved.publicKey({ signer: material })
      );
      const useSalt = salt ?? `0x${Date.now().toString(16)}${Math.floor(Math.random() * 0xffff).toString(16)}`;
      const address = computeAccountAddress(declared.classHash, useSalt, constructorCalldata);
      if (await predeployedAccounts(rpcUrl)) {
        await mint(rpcUrl, address, 1000n * 10n ** 18n);
      }
      const deployed = await deployPqAccount({
        rpcUrl,
        scheme: resolved,
        signerMaterial: material,
        classHash: declared.classHash,
        salt: useSalt,
        constructorCalldata
      });
      const receipt = await provider.waitForTransaction(deployed.transactionHash);
      return ok({ scheme: resolved.key, classHash: declared.classHash, ...deployed, receipt });
    } catch (error) {
      return fail(error);
    }
  }
);

server.registerTool(
  "execute",
  {
    description:
      "Send an invoke transaction from a deployed post-quantum account. The transaction hash is " +
      "signed by the configured signer and validated on-chain by the scheme's verifier.",
    inputSchema: {
      account: z.string().describe("deployed account address"),
      to: z.string().describe("target contract address"),
      entrypoint: z.string().describe("target entrypoint name, e.g. transfer"),
      calldata: z.array(z.string()).default([]).describe("call calldata felts"),
      ...schemeShape,
      ...rpcShape
    }
  },
  async (args: Overrides & { account: string; to: string; entrypoint: string; calldata: string[] }) => {
    try {
      const { account, to, entrypoint, calldata } = args;
      const rpcUrl = rpcOf(args);
      const resolved = schemeOf(args);
      if (resolved.stateful && BigInt(to) === BigInt(account)) {
        throw new Error("execute does not call the account itself for a stateful scheme; use ratchet_rotate to rotate.");
      }
      const result = await executeCalls({
        rpcUrl,
        scheme: resolved,
        signerMaterial: envSigner(resolved.key),
        accountAddress: account,
        calls: [{ contractAddress: to, entrypoint, calldata }]
      });
      const receipt = await createProvider(rpcUrl).waitForTransaction(result.transactionHash);
      return ok({ scheme: resolved.key, ...result, receipt });
    } catch (error) {
      return fail(error);
    }
  }
);

if (!LOCKED) server.registerTool(
  "sign_hash",
  {
    description: "Sign a transaction hash with the configured signer and return the signature felts.",
    inputSchema: { hash: z.string().describe("hash felt to sign"), scheme: schemeArg }
  },
  async ({ hash, scheme }) => {
    try {
      const resolved = schemeOf({ scheme });
      return ok({
        scheme: resolved.key,
        signature: await resolved.signHash({ hash, signer: envSigner(resolved.key) })
      });
    } catch (error) {
      return fail(error);
    }
  }
);

server.registerTool(
  "mint",
  {
    description: "Mint STRK to an address (devnet only).",
    inputSchema: {
      address: z.string().describe("recipient address"),
      strk: z.number().int().positive().default(1000).describe("amount in whole STRK"),
      ...rpcShape
    }
  },
  async (args: Overrides & { address: string; strk: number }) => {
    try {
      const { address, strk } = args;
      await mint(rpcOf(args), address, BigInt(strk) * 10n ** 18n);
      return ok({ minted: `${strk} STRK`, address });
    } catch (error) {
      return fail(error);
    }
  }
);

server.registerTool(
  "quickstart",
  {
    description:
      "Devnet golden path in one call: declare the scheme's account class, prefund the derived " +
      "address, deploy the account, and send one STRK transfer. Returns transaction hashes plus " +
      "the gas and fee each on-chain step consumed.",
    inputSchema: { ...schemeShape, ...rpcShape }
  },
  async (args: Overrides) => {
    try {
      const steps: string[] = [];
      const result = await quickstart({
        rpcUrl: rpcOf(args),
        schemeKey: schemeOf(args).key,
        log: (line) => steps.push(line)
      });
      return ok({ steps, ...result });
    } catch (error) {
      return fail(error);
    }
  }
);

if (LOCKED) {
  server.registerTool(
    "ratchet_status",
    {
      description:
        "Show the ratchet wallet's state from its signer: the bound account, the on-chain epoch and slot, " +
        "whether the ratchet is retired, and how many of the slot's 8 one-time keys were already released."
    },
    async () => {
      try {
        const resolved = schemeOf({});
        return ok(await ratchetStatus({ scheme: resolved, signerMaterial: envSigner(resolved.key) }));
      } catch (error) {
        return fail(error);
      }
    }
  );

  server.registerTool(
    "ratchet_rotate",
    {
      description:
        "Rotate the ratchet account with its SLH-DSA backup key to the next epoch. The signer derives the new key " +
        "itself. Use it when the signer reports lost state, a retired ratchet or an exhausted slot. Costs far more " +
        "gas than a normal transaction.",
      inputSchema: { account: z.string().describe("ratchet account address") }
    },
    async ({ account }) => {
      try {
        const resolved = schemeOf({});
        const result = await ratchetRotate({
          rpcUrl: DEFAULT_RPC,
          scheme: resolved,
          signerMaterial: envSigner(resolved.key),
          accountAddress: account
        });
        const receipt = await createProvider(DEFAULT_RPC).waitForTransaction(result.transactionHash);
        return ok({ scheme: resolved.key, ...result, receipt });
      } catch (error) {
        return fail(error);
      }
    }
  );
}

const transport = new StdioServerTransport();
await server.connect(transport);
