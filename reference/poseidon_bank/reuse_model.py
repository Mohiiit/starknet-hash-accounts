"""Attacker work to forge from r signatures that reuse one WOTS+C leaf.
Attacker knows chain values from m_i = min over the r signatures' digits, so any digest
with d_i >= m_i for all kept chains, sum S and zero dropped digits is forgeable.
Per try success = P(sum = S and d >= m) * w^-z. Expected tries = 1/that."""
import random, math, sys

def sample_sum_S(P, w, S, rng):
    # rejection sampling of a uniform digit vector with sum S (exact via DP + backward sampling)
    # DP: ways[k][s] = number of ways k digits sum to s
    pass

def ways_table(P, w, Smax):
    W = [[0]*(Smax+1) for _ in range(P+1)]
    W[0][0] = 1
    for k in range(1, P+1):
        acc = 0
        for s in range(Smax+1):
            # sum_{d=0}^{w-1} W[k-1][s-d]
            W[k][s] = sum(W[k-1][s-d] for d in range(w) if s-d >= 0)
    return W

def sample_vec(P, w, S, W, rng):
    v = []; s = S
    for k in range(P, 0, -1):
        r = rng.randrange(W[k][s]); acc = 0
        for d in range(w):
            if s-d < 0: break
            acc += W[k-1][s-d]
            if r < acc: v.append(d); s -= d; break
    return v

def p_dominate(m, w, S):
    # probability a uniform digit vector has sum S and d_i >= m_i
    dist = {0: 1.0}
    for mi in m:
        nd = {}
        for s, p in dist.items():
            for d in range(mi, w):
                if s + d <= S:
                    nd[s+d] = nd.get(s+d, 0) + p / w
        dist = nd
    return dist.get(S, 0.0)

def run(lg, P, S, z, trials=40, seed=1):
    w = 1 << lg
    rng = random.Random(seed)
    W = ways_table(P, w, S)
    out = []
    for r in (2, 3, 4, 6, 8):
        logs = []
        for _ in range(trials):
            sigs = [sample_vec(P, w, S, W, rng) for _ in range(r)]
            m = [min(col) for col in zip(*sigs)]
            p = p_dominate(m, w, S) * w ** (-z)
            logs.append(math.log2(1/p) if p > 0 else 999)
        logs.sort()
        out.append((r, logs[len(logs)//2], logs[0], logs[-1]))
    return out

if __name__ == "__main__":
    for (lg, P, S, z) in [(4, 32, 335, 0), (4, 32, 300, 0), (3, 43, 207, 0)]:
        print(f"lg_w={lg} P={P} S={S} z={z}: reuses -> log2(attacker tries) median [min,max]")
        for r, med, lo, hi in run(lg, P, S, z):
            print(f"   r={r}: 2^{med:.1f}  [2^{lo:.1f}, 2^{hi:.1f}]")
