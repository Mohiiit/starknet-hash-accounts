// Three one-base-unit STRK transfers in a fresh disposable Madara devnet.
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {calls, expectedChain, funder, provider, token, url} from '../argent/contracts/accounts-and-lattice/tools/common.mjs';

const require = createRequire(new URL('../argent/contracts/accounts-and-lattice/tools/package.json', import.meta.url));
const {Account, hash, stark, transaction} = require('starknet');
const [scheme, directory, artifacts] = process.argv.slice(2);
assert.ok(['ground', 'wots'].includes(scheme) && directory && artifacts,
  'Usage: node transfer.mjs wots|ground RUN_DIRECTORY ARTIFACT_DIRECTORY');
const output = path.resolve(directory);
const size = scheme === 'wots' ? 38 : 213;
const hex = n => '0x' + BigInt(n).toString(16);
const read = p => JSON.parse(fs.readFileSync(p, 'utf8'));
const save = (name, data) => fs.writeFileSync(path.join(output, name),
  JSON.stringify(data, (_, v) => typeof v === 'bigint' ? hex(v) : v, 2) + '\n');
const signTool = fileURLToPath(new URL('sign.py', import.meta.url));
const sign = (...args) => JSON.parse(execFileSync(process.env.PYTHON || 'python3',
  [signTool, scheme, output, ...args.map(String)], {encoding:'utf8'}));
const bounds = {
  l1_gas: {max_amount: 0n, max_price_per_unit: 1n},
  l1_data_gas: {max_amount: 512n, max_price_per_unit: 1n},
  l2_gas: {max_amount: 120000000n, max_price_per_unit: 150000n},
};
const storageKeys = ['ratchet_owner', 'ratchet_id', 'ratchet_state'].map(n => hex(hash.getSelectorFromName(n)));

async function rpc(method, params) {
  const response = await fetch(url, {method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({jsonrpc:'2.0', id:1, method:'starknet_' + method, params})});
  const body = await response.json();
  if (body.error) throw Error(JSON.stringify(body.error));
  return body.result;
}

async function receipt(tx) {
  for (let i = 0; i < 200; i++) {
    let r;
    try { r = await rpc('getTransactionReceipt', [tx]); }
    catch (e) { if (!/not found|not received|29|"code":25|not exist/i.test(e.message)) throw e; }
    if (r?.block_hash && r.block_number != null && await provider.getBlockNumber() >= r.block_number) {
      assert.equal(r.execution_status, 'SUCCEEDED');
      return r;
    }
    await new Promise(resolve => setTimeout(resolve, 500));
  }
  throw Error('Timed out waiting for accepted transaction');
}

async function declare(label) {
  const stem = path.join(artifacts, label);
  const contract = read(stem + '.contract_class.json');
  const casm = read(stem + '.compiled_contract_class.json');
  const id = read(stem + '-id.json');
  assert.equal(hash.computeContractClassHash(contract), id.classHash);
  assert.equal(hash.computeCompiledClassHash(casm, '0.14.2'), id.compiledClassHash);
  const res = await funder.declareIfNot({contract, classHash:id.classHash, compiledClassHash:id.compiledClassHash}, {tip:0n});
  if (res.transaction_hash) await receipt(res.transaction_hash);
  const actual = await rpc('getCompiledCasm', [id.classHash]);
  assert.equal(hash.computeCompiledClassHash(actual, '0.14.2'), id.compiledClassHash);
  return id.classHash;
}

async function storage(address, blockId = 'latest') {
  const values = await Promise.all(storageKeys.map(k => rpc('getStorageAt', [address, k, blockId])));
  return values.map(hex);
}

async function run() {
  assert.equal(hex(await provider.getChainId()), hex(expectedChain));
  fs.mkdirSync(output, {recursive:true, mode:0o700});
  fs.mkdirSync(path.join(output, 'cases'));
  fs.mkdirSync(path.join(output, 'public'));
  const key = sign('keygen');
  const commitment = hex(hash.computePoseidonHashOnElements(key));
  const library = await declare(scheme);
  const account = await declare('account');
  const constructor = ['0x5', commitment, '0x1', library, ...key];
  const deploy = await funder.deploy({classHash:account, constructorCalldata:constructor,
    salt:stark.randomAddress(), unique:false}, {tip:0n});
  await receipt(deploy.transaction_hash);
  const address = hex(deploy.contract_address[0]);
  assert.equal(hex(await provider.getClassHashAt(address)), hex(account));
  const type = await provider.callContract({contractAddress:address, entrypoint:'get_owner_type', calldata:[]});
  assert.equal(hex(type[0]), '0x5');
  const funding = await funder.execute([{contractAddress:token, entrypoint:'transfer', calldata:[address, String(20n * 10n ** 18n), '0']}], {tip:0n});
  await receipt(funding.transaction_hash);
  const rows = [];
  let previous, control;
  const signer = {async signTransaction(call, d) {
    const txHash = hash.calculateInvokeTransactionHash({...d, senderAddress:d.walletAddress,
      compiledCalldata:transaction.getExecuteCalldata(call, d.cairoVersion),
      nonceDataAvailabilityMode:stark.intDAM(d.nonceDataAvailabilityMode), feeDataAvailabilityMode:stark.intDAM(d.feeDataAvailabilityMode)});
    if (control === 'legacy') return ['0x1','0x2'];
    if (control === 'spent') return previous.signature;
    const slot = rows.length;
    assert.equal(Number(d.nonce), slot);
    const [owner, ...current] = await storage(address);
    assert.equal(owner, commitment);
    const payload = sign('sign', slot, txHash, ...current);
    assert.equal(payload.length, size);
    previous = {txHash, signature:['0x1', '0x5', commitment, hex(size), ...payload]};
    return previous.signature;
  }};
  const wallet = new Account({address, signer, provider, cairoVersion:'1'});
  const submit = () => wallet.execute(calls, {resourceBounds:bounds, tip:0n, skipValidate:false});
  const calldata = transaction.getExecuteCalldata(calls, '1').map(hex);
  for (let slot = 0; slot < 3; slot++) {
    const before = await storage(address);
    assert.deepEqual(before, [commitment, ...sign('state', slot)]);
    const {transaction_hash:txHash} = await submit();
    assert.equal(hex(txHash), hex(previous.txHash));
    const r = await receipt(txHash);
    const block = r.block_number;
    const [tx, trace, header, prior, next] = await Promise.all([
      rpc('getTransactionByHash',[txHash]), rpc('traceTransaction',[txHash]), rpc('getBlockWithTxHashes',[{block_number:block}]),
      storage(address,{block_number:block-1}), storage(address,{block_number:block})]);
    assert.deepEqual(header.transactions.map(hex), [hex(txHash)]);
    assert.equal(hex(tx.nonce), hex(slot));
    assert.deepEqual(tx.calldata.map(hex), calldata);
    assert.deepEqual(tx.signature.map(hex), previous.signature.map(hex));
    assert.deepEqual(before, prior);
    assert.deepEqual(next, [commitment, ...sign('state', slot+1)]);
    assert.ok(r.events.some(e => hex(e.from_address) === hex(token) && hex(e.keys[0]) === hex(hash.getSelectorFromName('Transfer'))
      && hex(e.keys[1]) === address && hex(e.keys[2]) === hex(calls[0].calldata[0])
      && e.data.length === 2 && hex(e.data[0]) === '0x1' && hex(e.data[1]) === '0x0'), 'missing one-unit STRK transfer event');
    const vi = trace.validate_invocation;
    assert.equal(hex(vi.class_hash), hex(account));
    assert.equal(hex(vi.contract_address), address);
    assert.equal(hex(vi.result[0]), '0x56414c4944');
    for (const entry of ['verify_ratchet', 'advance']) {
      const call = vi.calls.find(c => hex(c.class_hash) === hex(library) &&
        hex(c.entry_point_selector) === hex(hash.getSelectorFromName(entry)));
      assert.ok(call, 'missing authenticated library call: '+entry);
      if (entry === 'verify_ratchet') assert.equal(hex(call.result[0]), '0x1');
    }
    save('cases/'+(slot+1)+'.json', {account_class:account, library_class:library, constructor,
      sender:address, nonce:hex(slot), tx_hash:txHash, signature:tx.signature, calldata,
      initial_storage:storageKeys.map((k,i) => [k, prior[i]]), gas:vi.execution_resources.l2_gas, steps:null});
    save('public/'+(slot+1)+'.json', {block:header, receipt:r, tx, trace, prior, next});
    rows.push({block, tx_hash:txHash, gas:vi.execution_resources.l2_gas, felts:tx.signature.length});
    save('blocks.json', rows.map(({block,tx_hash}) => ({block,tx_hash})));
    console.log(scheme, 'accepted', slot+1, JSON.stringify(rows.at(-1)));
  }
  const rejected = [];
  for (control of ['spent', 'legacy']) {
    const before = await storage(address);
    const nonce = await wallet.getNonce();
    await assert.rejects(submit, /validation|55:|41:|invalid.signature/i);
    assert.equal(await wallet.getNonce(), nonce);
    assert.deepEqual(await storage(address), before);
    rejected.push(control);
  }
  save('state.json', {scheme, address, constructor, account, library, rows, rejected});
}

run().catch(e => {console.error(e.message); process.exitCode=1;});
