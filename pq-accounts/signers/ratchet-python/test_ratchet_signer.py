"""Tests for ratchet_signer.py, run as the CLI runs it: a subprocess with one JSON request on
stdin, against a fake loopback JSON-RPC node that serves the account's on-chain state.

Run: python3 -m unittest test_ratchet_signer -v   (from this directory)
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ratchet_signer as rs  # noqa: E402

CHAIN_ID = int.from_bytes(b"SN_SEPOLIA", "big")
ADDRESS = 0x4A11CE
DEMO = "unit-test"
LABEL = "account-0"
MASTER = __import__("hashlib").sha256(b"ratchet devnet demo master " + DEMO.encode()).digest()
KEYS = rs.Keys(MASTER, LABEL, CHAIN_ID)


class Chain:
    """On-chain view of one account: deployed flag, identifier, slot root and slot."""

    def __init__(self):
        self.deployed = False
        self.ident = rs.felt(KEYS.ident(1))
        self.root = rs.felt(KEYS.root(1, 0))
        self.slot = 0

    def set(self, epoch, slot, keys=KEYS):
        self.deployed = True
        self.ident = rs.felt(keys.ident(epoch))
        self.root = rs.felt(keys.root(epoch, slot))
        self.slot = slot


class FakeNode:
    def __init__(self, chain):
        chain_ref = chain

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["content-length"])))
                m, p = req["method"], req["params"]
                if m == "starknet_chainId":
                    out = {"result": hex(CHAIN_ID)}
                elif m == "starknet_getClassHashAt":
                    out = {"result": "0x1"} if chain_ref.deployed else {"error": {"code": 20, "message": "not found"}}
                elif m == "starknet_call":
                    sel = int(p[0]["entry_point_selector"], 16)
                    if sel == rs.SEL_RATCHET_ID:
                        out = {"result": [hex(chain_ref.ident)]}
                    else:
                        out = {"result": [hex(chain_ref.root), hex(chain_ref.slot)]}
                else:
                    out = {"error": {"code": -1, "message": m}}
                body = json.dumps({"jsonrpc": "2.0", "id": req["id"], **out}).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/rpc"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def details(nonce=1, version="0x3", **extra):
    d = {"walletAddress": hex(ADDRESS), "chainId": hex(CHAIN_ID), "nonce": hex(nonce), "version": version}
    d.update(extra)
    return d


TRANSFER = [{"contractAddress": "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d",
             "entrypoint": "transfer", "calldata": ["0x1", "0x2", "0x0"]}]


class SignerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, "state.json")
        self.chain = Chain()
        self.node = FakeNode(self.chain)

    def tearDown(self):
        self.node.server.shutdown()
        self.node.server.server_close()

    def run_signer(self, action, payload, state=None, env_extra=None):
        env = dict(os.environ)
        env.pop("RATCHET_SIGNER_TEST_CRASH", None)
        env.update(env_extra or {})
        p = subprocess.run(
            [sys.executable, os.path.join(HERE, "ratchet_signer.py"), "--state", state or self.state,
             "--rpc", self.node.url, "--demo-master", DEMO, "--label", LABEL],
            input=json.dumps({"scheme": "ratchet-blake2s", "action": action, "payload": payload}),
            capture_output=True, text=True, env=env)
        out = json.loads(p.stdout) if p.stdout.strip() else None
        return p.returncode, out, p.stderr

    def counters(self, state=None):
        with open(state or self.state) as f:
            return json.load(f)["counters"]

    def deploy(self):
        code, pk, _ = self.run_signer("public-key", {})
        self.assertEqual(code, 0)
        d = details(nonce=0, contractAddress=hex(ADDRESS), constructorCalldata=pk["publicKey"])
        code, out, err = self.run_signer("sign-deploy-account", {"hash": "0x123", "details": d})
        self.assertEqual(code, 0, err)
        self.chain.set(1, 1)
        return out

    def sign_tx(self, h, nonce=1, **kw):
        return self.run_signer("sign-transaction", {"hash": hex(h), "calls": TRANSFER, "details": details(nonce)}, **kw)

    def assert_valid(self, out, epoch, slot, tx_hash):
        sig = [int(v, 16) for v in out["signature"]]
        self.assertEqual(len(sig), 38)
        self.assertEqual(rs.root_from_sig(KEYS.ident(epoch), slot, sig, tx_hash), KEYS.root(epoch, slot))
        self.assertEqual(sig[0], rs.felt(KEYS.root(epoch, slot + 1)))
        return sig

    def test_deploy_signs_slot_zero_and_binds_address(self):
        out = self.deploy()
        self.assertEqual((out["epoch"], out["slot"], out["key"]), (1, 0, 0))
        self.assert_valid(out, 1, 0, 0x123)
        st = json.load(open(self.state))
        self.assertEqual(int(st["address"], 16), ADDRESS)
        # Another address is refused: one state file, one account.
        self.chain.deployed = False
        code, pk, _ = self.run_signer("public-key", {})
        d = details(nonce=0, contractAddress=hex(ADDRESS + 1), constructorCalldata=pk["publicKey"])
        code, out, err = self.run_signer("sign-deploy-account", {"hash": "0x124", "details": d})
        self.assertEqual(code, 2)
        self.assertIn("bound to account", err)

    def test_resign_same_nonce_uses_next_key_and_same_next_root(self):
        self.deploy()
        code, a, _ = self.sign_tx(0xAAA, nonce=1)
        self.assertEqual(code, 0)
        # The first transaction is dropped; the wallet re-signs nonce 1 (a fee bump changes the hash).
        code, b, _ = self.sign_tx(0xBBB, nonce=1)
        self.assertEqual(code, 0)
        self.assertEqual((a["key"], b["key"]), (0, 1))
        sa, sb = self.assert_valid(a, 1, 1, 0xAAA), self.assert_valid(b, 1, 1, 0xBBB)
        self.assertEqual(sa[0], sb[0])
        self.assertEqual(self.counters()["1:1"], 2)

    def test_ninth_signature_in_a_slot_is_refused(self):
        self.deploy()
        for k in range(8):
            code, out, _ = self.sign_tx(0x1000 + k)
            self.assertEqual((code, out["key"]), (0, k))
        code, out, err = self.sign_tx(0x2000)
        self.assertEqual(code, 2)
        self.assertIsNone(out)
        self.assertIn("exhausted", err)
        self.assertEqual(self.counters()["1:1"], 8)
        # Once one of them lands the slot moves and signing resumes at key 0.
        self.chain.set(1, 2)
        code, out, _ = self.sign_tx(0x3000, nonce=2)
        self.assertEqual((code, out["slot"], out["key"]), (0, 2, 0))

    def test_crash_after_persist_wastes_a_key_and_never_reuses_it(self):
        self.deploy()
        code, out, _ = self.sign_tx(0xAAA, env_extra={"RATCHET_SIGNER_TEST_CRASH": "after-persist"})
        self.assertEqual(code, 70)
        self.assertIsNone(out)  # nothing emitted
        self.assertEqual(self.counters()["1:1"], 1)  # but the key is spent
        code, out, _ = self.sign_tx(0xAAA)
        self.assertEqual((code, out["key"]), (0, 1))

    def test_crash_before_persist_emits_nothing(self):
        self.deploy()
        code, out, _ = self.sign_tx(0xAAA, env_extra={"RATCHET_SIGNER_TEST_CRASH": "before-persist"})
        self.assertEqual(code, 70)
        self.assertIsNone(out)
        self.assertNotIn("1:1", self.counters())
        # No signature left the process, so key 0 was never released and is still the next key.
        code, out, _ = self.sign_tx(0xAAA)
        self.assertEqual((code, out["key"]), (0, 0))

    def test_fee_estimate_and_raw_hash_are_refused(self):
        self.deploy()
        q = {"hash": "0xabc", "calls": TRANSFER, "details": details(version=hex(rs.QUERY_OFFSET + 3))}
        code, out, err = self.run_signer("sign-transaction", q)
        self.assertEqual(code, 2)
        self.assertIn("fee-estimate", err)
        code, out, err = self.run_signer("sign-hash", {"hash": "0xabc"})
        self.assertEqual(code, 2)
        self.assertNotIn("1:1", self.counters())

    def test_self_call_and_retired_and_foreign_key_are_refused(self):
        self.deploy()
        call = [{"contractAddress": hex(ADDRESS), "entrypoint": "rotate_ratchet", "calldata": ["0x1", "0x2"]}]
        code, _, err = self.run_signer("sign-transaction", {"hash": "0x1", "calls": call, "details": details()})
        self.assertIn("no rotation key prepared", err)
        self.chain.slot = rs.RETIRED_SLOT
        code, _, err = self.sign_tx(0x5)
        self.assertIn("retired", err)
        self.chain.set(1, 1)
        self.chain.root ^= 1
        code, _, err = self.sign_tx(0x5)
        self.assertIn("differs", err)
        self.assertNotIn("1:1", self.counters())

    def test_restore_means_state_lost_and_backup_rotation(self):
        self.deploy()
        self.sign_tx(0xAAA)
        restored = os.path.join(self.tmp, "restored.json")  # a fresh device with the same seed
        code, _, err = self.sign_tx(0xBBB, state=restored)
        self.assertEqual(code, 2)
        self.assertIn("state lost", err)
        code, rk, _ = self.run_signer("rotation-key", {"address": hex(ADDRESS)}, state=restored)
        self.assertEqual(rk["epoch"], 2)
        with open(restored) as f:
            salts = json.load(f)["epoch_salts"]
        self.assertEqual(len(bytes.fromhex(salts["2"])), 16)
        new_keys = rs.Keys(MASTER, LABEL, CHAIN_ID, salts)
        self.assertEqual(int(rk["id"], 16), rs.felt(new_keys.ident(2)))
        self.assertNotEqual(int(rk["id"], 16), rs.felt(KEYS.ident(2)))
        call = [{"contractAddress": hex(ADDRESS), "entrypoint": "rotate_ratchet", "calldata": [rk["id"], rk["root"]]}]
        code, out, err = self.run_signer("sign-transaction", {"hash": "0xc0ffee", "calls": call, "details": details(2)},
                                         state=restored)
        self.assertEqual(code, 0, err)
        sig = [int(v, 16) for v in out["signature"]]
        self.assertEqual((len(sig), sig[0]), (492, rs.TAG_BACKUP))
        _, pk = KEYS.backup()
        self.assertTrue(KEYS.slh.verify((0xC0FFEE).to_bytes(32, "big"), slh_bytes(sig[1:]), pk))
        # A re-signed rotation (dropped first attempt) installs the same key.
        code, rk2, _ = self.run_signer("rotation-key", {"address": hex(ADDRESS)}, state=restored)
        self.assertEqual(rk2, rk)
        # Still no ratchet signature at epoch 1; after the rotation lands, epoch 2 signs.
        code, _, err = self.sign_tx(0xBBB, state=restored)
        self.assertIn("state lost", err)
        self.chain.set(2, 0, new_keys)
        code, out, err = self.sign_tx(0xDDD, nonce=3, state=restored)
        self.assertEqual(code, 0, err)
        self.assertEqual((out["epoch"], out["slot"], out["key"]), (2, 0, 0))
        sig = [int(v, 16) for v in out["signature"]]
        self.assertEqual(rs.root_from_sig(new_keys.ident(2), 0, sig, 0xDDD), new_keys.root(2, 0))
        # The old device, still alive with the same seed, cannot sign in the new epoch.
        code, _, err = self.sign_tx(0xEEE, nonce=3)
        self.assertEqual(code, 2)
        self.assertIn("differs", err)

    def test_rotation_with_foreign_calldata_is_refused(self):
        self.deploy()
        code, rk, _ = self.run_signer("rotation-key", {"address": hex(ADDRESS)})
        call = [{"contractAddress": hex(ADDRESS), "entrypoint": "rotate_ratchet", "calldata": [rk["id"], "0x1234"]}]
        code, _, err = self.run_signer("sign-transaction", {"hash": "0x1", "calls": call, "details": details()})
        self.assertEqual(code, 2)
        self.assertIn("next-epoch key", err)

    def test_message_signature_is_domain_separated(self):
        self.deploy()
        code, out, err = self.run_signer("sign-message", {"hash": "0x1234"})
        self.assertEqual(code, 0, err)
        sig = [int(v, 16) for v in out["signature"]]
        self.assertEqual((len(sig), sig[0]), (492, rs.TAG_MESSAGE))
        _, pk = KEYS.backup()
        digest = rs.message_digest(CHAIN_ID, ADDRESS, 0x1234)
        self.assertEqual(int(out["digest"], 16), digest)
        self.assertTrue(KEYS.slh.verify(digest.to_bytes(32, "big"), slh_bytes(sig[1:]), pk))
        self.assertFalse(KEYS.slh.verify((0x1234).to_bytes(32, "big"), slh_bytes(sig[1:]), pk))


def slh_bytes(felts):
    out = b""
    for v in felts:
        words = [(v >> (32 * (3 - k))) & 0xFFFFFFFF for k in range(4)]
        out += b"".join(w.to_bytes(4, "little") for w in words)
    return out


if __name__ == "__main__":
    unittest.main()
