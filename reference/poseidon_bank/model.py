"""Cost model for a Poseidon WOTS+C bank signature (one key per payment).
Digits: L = ceil(128/lg_w) digits of lg_w bits; z trailing digits forced to 0 and dropped;
kept chains P = L - z must sum to S. Verifier walks P*(w-1) - S chain steps."""
import math
from functools import lru_cache

def sum_dist(P, w):
    d = [1.0]
    for _ in range(P):
        nd = [0.0] * (len(d) + w - 1)
        for s, p in enumerate(d):
            if p:
                for k in range(w):
                    nd[s + k] += p / w
        d = nd
    return d

if __name__ == "__main__":
    GAS_PERM, GAS_FELT = 1150, 5120  # measured: one unrolled chain step; one calldata felt
    H = 10
    rows = []
    for lg in range(2, 9):
        w = 1 << lg
        L = math.ceil(128 / lg)
        for z in range(0, 4):
            P = L - z
            dist = sum_dist(P, w)
            for budget_bits in (8, 12, 16, 20):
                # largest S whose expected grind (1/(P(sum=S) * w^-z)) fits the budget
                best = None
                for S in range(len(dist) - 1, -1, -1):
                    p = dist[S] * w ** (-z)
                    if p > 0 and 1 / p <= 2 ** budget_bits:
                        best = S
                        break
                if best is None:
                    continue
                steps = P * (w - 1) - best
                perms = steps + math.ceil(P / 2) + H + 1
                felts = P + H + 2
                gas = perms * GAS_PERM + felts * GAS_FELT
                rows.append((lg, z, P, best, budget_bits, steps, perms, felts, gas))

    print(f"{'lg_w':>4} {'z':>2} {'P':>3} {'S':>5} {'grind':>6} {'steps':>6} {'perms':>6} {'felts':>5} {'gas~':>8}")
    for r in sorted(rows, key=lambda r: r[-1])[:30]:
        lg, z, P, S, b, steps, perms, felts, gas = r
        print(f"{lg:>4} {z:>2} {P:>3} {S:>5} {'2^'+str(b):>6} {steps:>6} {perms:>6} {felts:>5} {gas:>8}")
    print("--- fewest perms (proving proxy), budget 2^16")
    for r in sorted([r for r in rows if r[4]==16], key=lambda r: r[6])[:8]:
        print(r)
    print("--- fewest felts, budget 2^16")
    for r in sorted([r for r in rows if r[4]==16], key=lambda r: (r[7], r[6]))[:8]:
        print(r)
