#!/usr/bin/env python3
"""
AIEHIS terminal benchmark (no GUI, no tkinter).

Measures execution time of:
  * system setup, user registration, device registration
  * login & authentication (total + per step + per entity)

Usage:  python benchmark_aiehis.py [-n 200] [--warmup 10]
Note: pure-Python ECC -> absolute numbers are much slower than C libraries
(e.g. MIRACL/OpenSSL).
"""
import argparse, gc, platform, statistics as st, sys, time
import aiehis_lab as A

pc = time.perf_counter


def bench(fn, n, warmup):
    for _ in range(warmup): fn()
    gc.collect(); gc.disable()
    xs = []
    for _ in range(n):
        t = pc(); fn(); xs.append((pc() - t) * 1000)   # ms
    gc.enable()
    return xs


def row(name, xs):
    sd = st.stdev(xs) if len(xs) > 1 else 0.0
    print(f"{name:<34}{st.mean(xs):>10.3f}{st.median(xs):>10.3f}"
          f"{min(xs):>10.3f}{max(xs):>10.3f}{sd:>10.3f}")


def header(title):
    print(f"\n{title}")
    print(f"{'operation':<34}{'mean':>10}{'median':>10}{'min':>10}{'max':>10}{'stdev':>10}   [ms]")
    print("-" * 94)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=200, help="iterations per measurement")
    ap.add_argument("--warmup", type=int, default=10)
    a = ap.parse_args()
    n, w = a.n, a.warmup

    print("=" * 94)
    print("AIEHIS BENCHMARK")
    print(f"Python {platform.python_version()} | {platform.system()} {platform.machine()} | "
          f"iterations={n}, warmup={w}")
    print("Curve secp160r1 (pure Python) | h=160b, h1=320b, h2=480b")
    print("=" * 94)

    # ---------------- setup & registration ----------------
    header("1) System setup & registration phases")
    row("System setup (server keygen)", bench(A.Server, n, w))

    srv = A.Server()
    cnt = [0]

    def user_reg():
        cnt[0] += 1
        A.User(f"user{cnt[0]}", "pw", "bio").register(srv)

    # server part is timed INSIDE the same iteration as the total, so
    # server-side + user-side = total (no cross-run noise)
    srv_t = []
    _orig = srv.register_user

    def _timed(HIDP, v=1):
        t = pc(); r = _orig(HIDP, v); srv_t.append((pc() - t) * 1000); return r

    srv.register_user = _timed
    t_user_total = bench(user_reg, n, w)
    srv.register_user = _orig
    srv_t = srv_t[w:]                                  # drop warm-up samples
    t_user_side = [a_ - b_ for a_, b_ in zip(t_user_total, srv_t)]
    row("User registration (total)", t_user_total)
    row("  server-side part", srv_t)
    row("  user-side part", t_user_side)

    cnt2 = [0]

    def dev_reg():
        cnt2[0] += 1
        A.Device(f"dev{cnt2[0]}").register(srv)

    row("IoT device registration (total)", bench(dev_reg, n, w))

    # ---------------- login & authentication ----------------
    srv = A.Server()
    user = A.User("alice", "pw123", "bio-A"); user.register(srv)
    dev = A.Device("dev-01"); dev.register(srv)
    nolog = lambda s: None

    steps = {"user_login": [], "server_auth": [], "device_auth": [],
             "server_verify": [], "user_key": []}
    totals = []

    def run_once(record=True):
        tm = {}
        t = pc()
        ok = A.run_protocol(user, dev, srv, nolog, tm=tm)
        d = (pc() - t) * 1000
        assert ok, "session keys mismatch!"
        if record:
            totals.append(d)
            for kx, v in tm.items(): steps[kx].append(v * 1000)

    for _ in range(w): run_once(False)
    gc.collect(); gc.disable()
    for _ in range(n): run_once()
    gc.enable()

    header("2) Login & authentication phase (all 5 steps, incl. verification)")
    row("1. User login + request",       steps["user_login"])
    row("2. Hospital server auth",       steps["server_auth"])
    row("3. IoT device auth + key",      steps["device_auth"])
    row("4. Server verification",        steps["server_verify"])
    row("5. User session key",           steps["user_key"])
    print("-" * 94)
    row("TOTAL login & authentication",  totals)

    # per-entity totals
    ent_u = [a_ + b_ for a_, b_ in zip(steps["user_login"], steps["user_key"])]
    ent_s = [a_ + b_ for a_, b_ in zip(steps["server_auth"], steps["server_verify"])]
    header("   Per-entity computation time")
    row("User (steps 1+5)", ent_u)
    row("Hospital server (steps 2+4)", ent_s)
    row("IoT device (step 3)", steps["device_auth"])


if __name__ == "__main__":
    sys.exit(main())
