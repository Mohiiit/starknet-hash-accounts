#!/usr/bin/env python3
"""External signer for the `ratchet-blake2s` scheme (RatchetBlake2sAccount).

Speaks the pq-accounts CLI signer protocol: one JSON request on stdin, one JSON response on
stdout, a non-zero exit with the reason on stderr when it refuses.

The ratchet account and its state rules are described in crates/hss/README.md. This signer
is the "device" side of those rules:

- Keys. For epoch e, the ratchet identifier I and the RFC 8554 SEED come from the master
  secret, the chain id, an account label, e and a per-epoch salt (`derive`). The deploy key
  (epoch 1, empty salt) cannot come from the account address, because the address is a hash
  of the constructor key; the label is the per-account input instead, and the state file
  binds the label to the one address it deploys. Every rotation draws a fresh 16-byte salt
  for the epoch it installs and persists it before releasing the key, so no other device
  with the same seed can derive, or sign with, a rotated-in key. The SLH-DSA-128s BLAKE2s
  backup key comes from the master secret and the label and is stateless.
- Slot. Read from the chain (`ratchet_id`, `ratchet_state`) on every request, never from
  the transaction nonce. The signer also checks that the chain's I and slot root equal its
  own derivation.
- Counter. One counter per (epoch, slot) in the state file. It is incremented and written
  atomically (temporary file, fsync, rename, fsync of the directory) under an exclusive
  lock BEFORE the signature is computed and emitted, so a crash can waste a key but never
  release one key twice. Eight keys per slot; a ninth request at one slot is refused.
- Fee estimates. Query-version transactions (version >= 2^128) are refused: estimate with
  SKIP_VALIDATE, which sends no signature request.
- Raw hashes. `sign-hash` is refused: a ratchet key signs only a transaction whose hash,
  calls and details it was given, and the next root is always this signer's own.
- Backup key. Signs only (a) a transaction whose single call is `rotate_ratchet` on the
  bound account with exactly this signer's key for the next epoch, and (b) off-chain
  messages, over `poseidon(MESSAGE_DOMAIN, chain_id, account, hash)` with a leading tag 3.
- Restore. A missing state file for an account that exists on chain means the state is
  lost. The signer then refuses ratchet signatures until the account has been rotated, with
  the backup key, to an epoch above the one it found on chain. The rotation's fresh salt
  also fences off the old device if it is still alive: it cannot derive the new key.

The host computes the transaction hash. This signer does not recompute it from the calls
and details, so a host that lies about the hash can obtain a ratchet signature on another
transaction of the same account. A state file rolled back from a copy is not detected.

DEVNET DEMO: `--demo-master LABEL` derives the master secret from a public label, so anyone
can rebuild the keys. Use `--master-file` with a secret file for anything else.
"""
import argparse
import fcntl
import hashlib
import json
import os
import struct
import sys
import tempfile
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "reference", "slh_dsa"))
from hss_ref import Hss, OtsParams, u16, u32  # noqa: E402
from poseidon_ref import hash_many  # noqa: E402
from slh_ref import P128S, SLH  # noqa: E402

N = 16
SLOT_KEYS = 8
VH = 31  # virtual tree height
SLOT_H = 3
D_LEAF, D_INTR = 0x8282, 0x8383
RETIRED_SLOT = 0xFFFFFFFF
QUERY_OFFSET = 1 << 128
TAG_BACKUP = 2
TAG_MESSAGE = 3
MESSAGE_DOMAIN = int.from_bytes(b"RATCHET_OFFCHAIN_MESSAGE_V1", "big")
OTS = OtsParams(16, 4, kind="wotsc", s=292, z=0, typecode=0xB2521004)

SEL_RATCHET_STATE = 0x2E6B11014E0D3EE04311C190CC9093BF377F5DA42EB21C6E9605F4057B7E033
SEL_RATCHET_ID = 0x3B833B1CBC0F4426A07D7425B2CDCC5178A14E0FB609DC3FE352A20165540F2
SEL_ROTATE = 0x1EDE151A7093587ECF9F10BBE3A484D126F3B888AA60FBFC8A174F98719D9E4

hss = Hss("blake2s", N)


class Refused(Exception):
    """A request the signer will not sign; the message says why."""


# ---- encodings ----------------------------------------------------------------------------


def felt(v16):
    """A 16-byte value as the account reads it: four little-endian u32 words, big-endian
    order of words."""
    x = 0
    for w in struct.unpack("<4I", v16):
        x = (x << 32) | w
    return x


def unfelt(x):
    return b"".join(struct.pack("<I", (x >> (32 * (3 - k))) & 0xFFFFFFFF) for k in range(4))


def msg_bytes(tx_hash):
    """The eight transaction-hash words the account feeds to BLAKE2s."""
    return b"".join(struct.pack("<I", (tx_hash >> (32 * (7 - k))) & 0xFFFFFFFF) for k in range(8))


def to_int(v):
    return int(v, 0) if isinstance(v, str) else int(v)


def hexs(x):
    return hex(x)


# ---- key derivation -----------------------------------------------------------------------


def derive(master, chain_id, label, epoch, salt=b""):
    """The (I, SEED) of one epoch. `salt` is empty for epoch 1 and 16 fresh random bytes for
    every epoch a rotation installs."""
    ctx = chain_id.to_bytes(32, "big") + hashlib.sha256(label.encode()).digest() + u32(epoch) + salt
    ident = struct.pack("<I", epoch) + hashlib.blake2s(b"I" + ctx, key=master).digest()[:12]
    seed = hashlib.blake2s(b"S" + ctx, key=master).digest()
    return ident, seed


def slot_tree(ident, seed, n):
    """The nodes of slot n keyed by node number, and the slot root."""
    T = {}
    for j in range(SLOT_KEYS):
        q = 8 * n + j
        K = hss.ots_pub(OTS, ident, q, seed)
        r = 2**VH + q
        T[r] = hss.H(ident + u32(r) + u16(D_LEAF) + K)
    level = [2**VH + 8 * n + j for j in range(SLOT_KEYS)]
    while len(level) > 1:
        nxt = []
        for a in range(0, len(level), 2):
            r = level[a] // 2
            T[r] = hss.H(ident + u32(r) + u16(D_INTR) + T[level[a]] + T[level[a + 1]])
            nxt.append(r)
        level = nxt
    return T, T[2 ** (VH - SLOT_H) + n]


def root_from_sig(ident, n, sig, tx_hash):
    """The slot root a 38-felt ratchet signature leads to (the account's check), or None."""
    next_root, j, C = unfelt(sig[0]), sig[1], unfelt(sig[2])
    y = [unfelt(v) for v in sig[3:35]]
    pth = [unfelt(v) for v in sig[35:38]]
    q = 8 * n + j
    Kc = hss.ots_candidate(OTS, ident, q, C, y, msg_bytes(tx_hash) + next_root)
    if Kc is None:
        return None
    r = 2**VH + q
    node = hss.H(ident + u32(r) + u16(D_LEAF) + Kc)
    for sib in pth:
        node = hss.H(ident + u32(r // 2) + u16(D_INTR) + (sib + node if r % 2 else node + sib))
        r //= 2
    return node


def ratchet_sign(ident, seed, n, j, tx_hash):
    """Key j of slot n signs `tx_hash || root(n + 1)`: the 38-felt signature."""
    T, root = slot_tree(ident, seed, n)
    _, next_root = slot_tree(ident, seed, n + 1)
    q = 8 * n + j
    C, y = hss.ots_sign(OTS, ident, q, seed, msg_bytes(tx_hash) + next_root)
    r = 2**VH + q
    pth = []
    for _ in range(SLOT_H):
        pth.append(T[r ^ 1])
        r //= 2
    sig = [felt(next_root), j, felt(C)] + [felt(v) for v in y] + [felt(v) for v in pth]
    assert root_from_sig(ident, n, sig, tx_hash) == root, "self-check failed"
    return sig


def enc_slh(v):
    words = [int.from_bytes(v[4 * i:4 * i + 4], "little") for i in range(4)]
    return (words[0] << 96) | (words[1] << 64) | (words[2] << 32) | words[3]


class Keys:
    """All keys of one (master, label, chain)."""

    def __init__(self, master, label, chain_id, salts=None):
        self.master, self.label, self.chain_id = master, label, chain_id
        self.salts = salts if salts is not None else {}
        self.slh = SLH("blake2s", P128S)
        self._backup = None

    def _salt(self, epoch):
        return bytes.fromhex(self.salts.get(str(epoch), ""))

    def ident(self, epoch):
        return derive(self.master, self.chain_id, self.label, epoch, self._salt(epoch))[0]

    def seed(self, epoch):
        return derive(self.master, self.chain_id, self.label, epoch, self._salt(epoch))[1]

    def root(self, epoch, slot):
        return slot_tree(self.ident(epoch), self.seed(epoch), slot)[1]

    def backup(self):
        if self._backup is None:
            ctx = b"backup" + hashlib.sha256(self.label.encode()).digest()
            parts = [hashlib.blake2s(ctx + bytes([k]), key=self.master).digest()[:N] for k in range(3)]
            self._backup = self.slh.keygen_internal(*parts)
        return self._backup

    def backup_public_key(self):
        pk = self.backup()[1]
        return [enc_slh(pk[:N]), enc_slh(pk[N:])]

    def backup_sign(self, value):
        """SLH-DSA (pure, empty context) over the 32-byte big-endian encoding of `value`."""
        sk, pk = self.backup()
        m = value.to_bytes(32, "big")
        sig = self.slh.sign(m, sk)
        assert self.slh.verify(m, sig, pk), "backup self-check failed"
        return [enc_slh(sig[i:i + N]) for i in range(0, len(sig), N)]

    def public_key(self):
        """Constructor calldata: [I, root of slot 0, backup PK.seed, backup PK.root] at epoch 1."""
        return [felt(self.ident(1)), felt(self.root(1, 0))] + self.backup_public_key()


def message_digest(chain_id, address, hash_value):
    return hash_many([MESSAGE_DOMAIN, chain_id, address, hash_value])


# ---- chain access -------------------------------------------------------------------------


class Rpc:
    """The few JSON-RPC reads the signer needs."""

    def __init__(self, url, allow_remote=False):
        host = urllib.parse.urlparse(url).hostname
        if not allow_remote and host not in ("127.0.0.1", "localhost", "::1"):
            raise Refused(f"refusing non-loopback RPC {url}; this signer is for a local devnet")
        self.url = url

    def _call(self, method, params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(self.url, body, {"content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            out = json.loads(resp.read())
        if "error" in out:
            raise RuntimeError(f"{method}: {out['error']}")
        return out["result"]

    def chain_id(self):
        return int(self._call("starknet_chainId", []), 16)

    def deployed(self, address):
        try:
            self._call("starknet_getClassHashAt", ["latest", hexs(address)])
            return True
        except RuntimeError:
            return False

    def view(self, address, selector):
        req = {"contract_address": hexs(address), "entry_point_selector": hexs(selector), "calldata": []}
        return [int(v, 16) for v in self._call("starknet_call", [req, "latest"])]

    def ratchet(self, address):
        """(I, root, slot) as stored on chain."""
        ident = self.view(address, SEL_RATCHET_ID)[0]
        root, slot = self.view(address, SEL_RATCHET_STATE)
        return ident, root, slot


# ---- state file ---------------------------------------------------------------------------


class State:
    """The signer's persistent state, held under an exclusive lock for one request."""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        self._lock = open(self.path + ".lock", "a+")
        fcntl.flock(self._lock, fcntl.LOCK_EX)
        self.existed = os.path.exists(self.path)
        if self.existed:
            with open(self.path) as f:
                self.data = json.load(f)
        else:
            self.data = {"version": 1, "chain_id": None, "label": None, "address": None,
                         "min_epoch": 1, "counters": {}, "epoch_salts": {}}
        self.data.setdefault("epoch_salts", {})

    def write(self):
        d = os.path.dirname(self.path)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".ratchet-state-")
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        dfd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        self.existed = True

    def used(self, epoch, slot):
        return self.data["counters"].get(f"{epoch}:{slot}", 0)

    def reserve(self, epoch, slot):
        """Takes the next key of (epoch, slot) and persists the counter before returning it."""
        j = self.used(epoch, slot)
        if j >= SLOT_KEYS:
            raise Refused(f"slot {slot} of epoch {epoch} is exhausted: all {SLOT_KEYS} keys were "
                          "released. Wait for one of those transactions to land, or rotate with the backup key.")
        self.data["counters"][f"{epoch}:{slot}"] = j + 1
        crash_hook("before-persist")
        self.write()
        crash_hook("after-persist")
        return j


def crash_hook(point):
    """Test hook: RATCHET_SIGNER_TEST_CRASH=<point> kills the process at that point."""
    if os.environ.get("RATCHET_SIGNER_TEST_CRASH") == point:
        os._exit(70)


# ---- the signer ---------------------------------------------------------------------------


class Signer:
    def __init__(self, master, label, state_path, rpc):
        self.master, self.label, self.rpc = master, label, rpc
        self.state = State(state_path)
        self.chain_id = rpc.chain_id()
        st = self.state.data
        if st["chain_id"] is not None and int(st["chain_id"], 16) != self.chain_id:
            raise Refused("state file belongs to another chain")
        if st["label"] is not None and st["label"] != label:
            raise Refused("state file belongs to another account label")
        self.keys = Keys(master, label, self.chain_id, st["epoch_salts"])

    def _bind(self, address):
        st = self.state.data
        if st["address"] is not None and int(st["address"], 16) != address:
            raise Refused(f"this signer state is bound to account {st['address']}; refusing {hexs(address)}. "
                          "Use a new --label and --state for another account.")
        st["address"], st["chain_id"], st["label"] = hexs(address), hexs(self.chain_id), self.label

    def _check_details(self, details):
        version = to_int(details.get("version", "0x3"))
        if version >= QUERY_OFFSET:
            raise Refused("refusing to sign a fee-estimate (query) transaction: a signed estimate "
                          "would spend a one-time key. Estimate with SKIP_VALIDATE instead.")
        if "chainId" in details and to_int(details["chainId"]) != self.chain_id:
            raise Refused("details.chainId differs from the chain this signer reads")

    def public_key(self):
        return {"publicKey": [hexs(v) for v in self.keys.public_key()]}

    def sign_deploy(self, payload):
        details = payload["details"]
        self._check_details(details)
        address = to_int(details["contractAddress"])
        if self.rpc.deployed(address):
            raise Refused("account already deployed; refusing a second deploy signature")
        expected = self.keys.public_key()
        calldata = [to_int(v) for v in details.get("constructorCalldata", [])]
        if calldata != expected:
            raise Refused("constructor calldata is not this signer's epoch-1 key")
        self._bind(address)
        j = self.state.reserve(1, 0)
        sig = ratchet_sign(self.keys.ident(1), self.keys.seed(1), 0, j, to_int(payload["hash"]))
        return {"signature": [hexs(v) for v in sig], "slot": 0, "key": j, "epoch": 1}

    def _rotation(self, chain_epoch, create):
        """The key a rotation from `chain_epoch` installs. Its derivation takes 16 fresh random
        bytes, drawn once per target epoch and persisted before the key is released: another
        device with the same seed (an old device after a restore) cannot derive it, so it
        refuses to sign in the new epoch."""
        e = chain_epoch + 1
        salts = self.state.data["epoch_salts"]
        if str(e) not in salts:
            if not create:
                raise Refused(f"no rotation key prepared for epoch {e}: request rotation-key first")
            salts[str(e)] = os.urandom(16).hex()
            self.state.write()
        return e, felt(self.keys.ident(e)), felt(self.keys.root(e, 0))

    def sign_transaction(self, payload):
        details = payload["details"]
        self._check_details(details)
        address = to_int(details["walletAddress"])
        calls = payload.get("calls") or []
        ident, root, slot = self.rpc.ratchet(address)
        chain_epoch = ident >> 96
        st = self.state.data
        if st["address"] is None:
            if not self.rpc.deployed(address):
                raise Refused("unknown account: deploy it with this signer first")
            # Restore: the state of this account is lost. Only a backup rotation is allowed,
            # to an epoch above every epoch an earlier device may have used.
            self._bind(address)
            st["min_epoch"] = max(st["min_epoch"], chain_epoch + 1)
            self.state.write()
        else:
            self._bind(address)
        if is_rotation(calls, address):
            e, new_id, new_root = self._rotation(chain_epoch, create=False)
            args = [to_int(v) for v in calls[0].get("calldata", [])]
            if args != [new_id, new_root]:
                raise Refused("rotate_ratchet calldata is not this signer's next-epoch key")
            sig = [TAG_BACKUP] + self.keys.backup_sign(to_int(payload["hash"]))
            return {"signature": [hexs(v) for v in sig], "backup": True, "toEpoch": e}
        for c in calls:
            if to_int(c.get("contractAddress", c.get("to", "0x0"))) == address:
                raise Refused("refusing a ratchet signature on a call to the account itself")
        if slot == RETIRED_SLOT:
            raise Refused("the ratchet is retired (a backup transaction landed without its rotation): rotate again")
        if chain_epoch < st["min_epoch"]:
            raise Refused(f"state lost for epoch {chain_epoch} (restored signer): rotate with the backup key to "
                          f"epoch {st['min_epoch']} or above before signing")
        if felt(self.keys.ident(chain_epoch)) != ident or felt(self.keys.root(chain_epoch, slot)) != root:
            raise Refused("the chain's ratchet key differs from this signer's derivation")
        j = self.state.reserve(chain_epoch, slot)
        sig = ratchet_sign(self.keys.ident(chain_epoch), self.keys.seed(chain_epoch), slot, j, to_int(payload["hash"]))
        return {"signature": [hexs(v) for v in sig], "slot": slot, "key": j, "epoch": chain_epoch}

    def rotation_key(self, payload):
        address = to_int(payload["address"])
        ident, _, _ = self.rpc.ratchet(address)
        if self.state.data["address"] is None:
            if not self.rpc.deployed(address):
                raise Refused("unknown account: deploy it with this signer first")
            self._bind(address)
            self.state.data["min_epoch"] = max(self.state.data["min_epoch"], (ident >> 96) + 1)
        else:
            self._bind(address)
        e, new_id, new_root = self._rotation(ident >> 96, create=True)
        return {"epoch": e, "id": hexs(new_id), "root": hexs(new_root)}

    def sign_message(self, payload):
        address = to_int(payload.get("address") or self.state.data["address"] or "0x0")
        if self.state.data["address"] is None or int(self.state.data["address"], 16) != address:
            raise Refused("message signing needs the bound account address")
        digest = message_digest(self.chain_id, address, to_int(payload["hash"]))
        sig = [TAG_MESSAGE] + self.keys.backup_sign(digest)
        return {"signature": [hexs(v) for v in sig], "digest": hexs(digest)}

    def status(self, payload):
        st = self.state.data
        address = to_int(payload.get("address") or st["address"] or "0x0")
        out = {"address": st["address"], "minEpoch": st["min_epoch"], "stateFile": self.state.path}
        if address and self.rpc.deployed(address):
            ident, _, slot = self.rpc.ratchet(address)
            e = ident >> 96
            out.update({"epoch": e, "slot": slot, "retired": slot == RETIRED_SLOT,
                        "keysUsedInSlot": self.state.used(e, slot), "keysPerSlot": SLOT_KEYS})
        return out


def is_rotation(calls, address):
    return (len(calls) == 1
            and to_int(calls[0].get("contractAddress", calls[0].get("to", "0x0"))) == address
            and calls[0].get("entrypoint") in ("rotate_ratchet", hexs(SEL_ROTATE)))


def load_master(args):
    if args.master_file:
        with open(args.master_file) as f:
            master = bytes.fromhex(f.read().strip().removeprefix("0x"))
    elif args.demo_master:
        master = hashlib.sha256(b"ratchet devnet demo master " + args.demo_master.encode()).digest()
    else:
        raise Refused("pass --master-file (a hex secret) or --demo-master LABEL (public demo key)")
    if not 16 <= len(master) <= 32:
        raise Refused("the master secret must be 16 to 32 bytes")
    return master


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--state", required=True, help="state file (one per account)")
    ap.add_argument("--rpc", default="http://127.0.0.1:5050/rpc")
    ap.add_argument("--label", default="account-0", help="account label for key derivation")
    ap.add_argument("--master-file")
    ap.add_argument("--demo-master", help="derive the master from this PUBLIC label (devnet demo only)")
    ap.add_argument("--allow-remote-rpc", action="store_true")
    args = ap.parse_args()
    try:
        req = json.loads(sys.stdin.read())
        action = req.get("action")
        if action == "sign-hash":
            raise Refused("raw hash signing is disabled for the ratchet scheme")
        signer = Signer(load_master(args), args.label, args.state, Rpc(args.rpc, args.allow_remote_rpc))
        payload = req.get("payload") or {}
        handlers = {
            "public-key": lambda: signer.public_key(),
            "sign-deploy-account": lambda: signer.sign_deploy(payload),
            "sign-transaction": lambda: signer.sign_transaction(payload),
            "rotation-key": lambda: signer.rotation_key(payload),
            "sign-message": lambda: signer.sign_message(payload),
            "status": lambda: signer.status(payload),
        }
        if action not in handlers:
            raise Refused(f"unsupported action {action}")
        out = handlers[action]()
    except Refused as e:
        sys.stderr.write(f"ratchet_signer refused: {e}\n")
        sys.exit(2)
    sys.stderr.write(f"ratchet_signer: {action} " + json.dumps({k: v for k, v in out.items() if k != 'signature'}) + "\n")
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
