"""
AIEHIS Authentication & Key Agreement Laboratory
Implements the revised protocol (system setup, user registration with
credential status, IoT device registration, login/authentication, 4 message flow).

Parameter sizes follow the symbol table of the paper:
  h = 160 bit, h1 = 320 bit, h2 = 480 bit, 160-bit curve (secp160r1, point = 320 bit),
  D_ID = 160 bit, exp_d = 32 bit, v_U = 32 bit, Status_U = 3 bit.
Demo code: real ECC (pure Python), hashes built from SHA-256, toy fuzzy extractor.
"""
import hashlib, secrets, time

# =====================================================================
# Elliptic curve secp160r1 (affine arithmetic, pure Python)
# =====================================================================
_p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFF
_a = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFC
_b = 0x1C97BEFC54BD7A8B65ACF89F81D4D4ADC565FA45
_n = 0x0100000000000000000001F4C8F927AED3CA752257
_Gx = 0x4A96B5688EF573284664698968C38BB913CBFC82
_Gy = 0x23A628553168947D59DCC912042351377AC5FB32
FB = 20  # field element size in bytes (160 bit)


class Point:
    __slots__ = ("x", "y")

    def __init__(self, x=None, y=None):
        self.x, self.y = x, y  # None,None = point at infinity

    def __eq__(self, o):
        return isinstance(o, Point) and self.x == o.x and self.y == o.y

    def __add__(self, o):
        if self.x is None: return o
        if o.x is None: return self
        if self.x == o.x:
            if (self.y + o.y) % _p == 0:
                return Point()
            lam = (3 * self.x * self.x + _a) * pow(2 * self.y, -1, _p) % _p
        else:
            lam = (o.y - self.y) * pow(o.x - self.x, -1, _p) % _p
        x3 = (lam * lam - self.x - o.x) % _p
        return Point(x3, (lam * (self.x - x3) - self.y) % _p)

    def __rmul__(self, k):
        k %= _n
        r, q = Point(), self
        while k:
            if k & 1: r = r + q
            q = q + q
            k >>= 1
        return r

    def to_bytes(self):          # bit-string representation  x||y  (320 bit)
        return self.x.to_bytes(FB, "big") + self.y.to_bytes(FB, "big")

    @staticmethod
    def from_bytes(b):
        return Point(int.from_bytes(b[:FB], "big"), int.from_bytes(b[FB:2 * FB], "big"))

    def on_curve(self):
        return (self.y * self.y - (self.x ** 3 + _a * self.x + _b)) % _p == 0

    def short(self):
        return f"({hex(self.x)[:12]}…, {hex(self.y)[:12]}…)"


P = Point(_Gx, _Gy)   # base point P


def rand_scalar():
    return secrets.randbelow(_n - 1) + 1


# =====================================================================
# Hash functions  h(.), h1(.), h2(.)  (domain separated, length-prefixed)
# =====================================================================
def enc(x):
    if isinstance(x, Point): return x.to_bytes()
    if isinstance(x, int):   return x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
    if isinstance(x, str):   return x.encode()
    return bytes(x)


def _H(tag, nbytes, *args):
    out, ctr = b"", 0
    while len(out) < nbytes:
        m = hashlib.sha256(tag + ctr.to_bytes(2, "big"))
        for a in args:
            e = enc(a)
            m.update(len(e).to_bytes(4, "big") + e)
        out += m.digest()
        ctr += 1
    return out[:nbytes]


def h(*a):  return _H(b"h", 20, *a)    # 160-bit
def h1(*a): return _H(b"h1", 40, *a)   # 320-bit
def h2(*a): return _H(b"h2", 60, *a)   # 480-bit


def xor(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))


def to_scalar(b): return int.from_bytes(b, "big") % _n


# fuzzy extractor (demo, exact match only)
def Gen(bio):
    tau = secrets.token_bytes(16)
    return h(bio, tau), tau


def Rep(bio, tau):
    return h(bio, tau)


# =====================================================================
# Entities
# =====================================================================
# Status_U : 3-bit credential status
ACTIVE, REVOKED, SUPERSEDED = 0b001, 0b010, 0b011
STATUS_NAME = {ACTIVE: "Active", REVOKED: "Revoked", SUPERSEDED: "Superseded"}

DELTA_T_MS = 5000   # upper bound on message transmission delay (Delta T)
ts_now = lambda: int(time.time() * 1000)
fresh = lambda ts: abs(ts_now() - ts) <= DELTA_T_MS


class Server:
    def __init__(self):                                   # System setup
        self.sk = rand_scalar()
        self.PK = self.sk * P
        self.users = {}      # HIDP_cur -> {"v": 32-bit int, "status": 3-bit int}
        self.devices = {}    # D_ID (160-bit) -> exp_d (32-bit)

    # --- user registration (server computation)
    def register_user(self, HIDP, v=1):
        cert_us = to_scalar(h(HIDP, self.sk)) * self.sk % _n
        CERT_us = cert_us * P
        assert 0 <= v < 2 ** 32
        self.users[HIDP] = {"v": v, "status": ACTIVE}
        return CERT_us

    # --- device registration (server computation)
    def _cert_ds(self, DID, exp_d):
        return int.from_bytes(h(DID, self.sk, exp_d.to_bytes(4, "big")), "big")

    def register_device(self, DID, exp_d):
        self.devices[DID] = exp_d
        return self._cert_ds(DID, exp_d)

    def set_status(self, HIDP, status):
        self.users[HIDP]["status"] = status


class User:
    def __init__(self, uid, pw, bio):
        self.uid, self.pw, self.bio = uid, pw, bio

    def register(self, server):
        sigma, self.tau = Gen(self.bio)
        self.HIDP = h(self.uid, sigma, self.pw)
        self.v = 1
        CERT = server.register_user(self.HIDP, self.v)
        HUID = h2(self.uid, self.pw, sigma)
        self.P1 = h(CERT, self.HIDP, HUID)
        data = CERT.to_bytes() + self.HIDP                     # CERT_us || HIDP_U
        self.R_P = xor(data, HUID)                             # 320+160 = 480 bit       # smart-card values
        self.CERT_card = CERT                                  # (P1, R_P, tau, CERT_us)


class Device:
    def __init__(self, name):
        self.name = name
        self.did = h(name)          # D_ID : 160-bit identity

    def register(self, server):
        self.exp_d = (int(time.time()) + 10 ** 6) & 0xFFFFFFFF   # 32-bit expiry
        self.cert_ds = server.register_device(self.did, self.exp_d)


# =====================================================================
# Login & authentication  (returns a log; raises ValueError on rejection)
# =====================================================================
def run_protocol(user, device, server, L, tamper=None, tm=None):
    """tm: optional dict; if given, receives per-step durations in seconds."""
    DID = device.did
    _marks = [("start", time.perf_counter())]
    mark = lambda name: _marks.append((name, time.perf_counter()))

    # ---------- 1. User login ----------
    L("\n===== 1. USER LOGIN =====")
    sigma_s = Rep(user.bio, user.tau)
    HUID_s = h2(user.uid, user.pw, sigma_s)
    data = xor(user.R_P, HUID_s)                       # 480 bit
    CERT_s, HIDP_s = Point.from_bytes(data[:40]), data[40:]
    if user.P1 != h(CERT_s, HIDP_s, HUID_s):
        raise ValueError("Login failed: P1 verification failed (wrong ID/PW/biometric)")
    L("P1 verification: SUCCESS")

    n1, TS1 = rand_scalar(), ts_now()
    C1 = n1 * P
    C2 = n1 * server.PK
    C3 = xor(HIDP_s + DID, h1(C2, TS1))               # 160+160 = 320 bit
    C4 = h(DID, C2, C3, CERT_s, TS1)
    L(f"TS1={TS1}\nC1={C1.short()}\nC2={C2.short()}\nC3={C3.hex()[:32]}…\nC4={C4.hex()[:32]}…")
    L("User -> Server : (C1, C3, C4, TS1)")
    if tamper == "replay":
        TS1 -= 60_000           # stale timestamp

    # ---------- 2. Hospital server authentication ----------
    mark("user_login")
    L("\n===== 2. SERVER AUTHENTICATION =====")
    if not fresh(TS1): raise ValueError("Server: TS1 not fresh (replay)")
    C2_s = server.sk * C1
    rec = xor(C3, h1(C2_s, TS1))
    HIDP_ss, DID_s = rec[:20], rec[20:]
    rec_u = server.users.get(HIDP_ss)
    if rec_u is None:
        raise ValueError("Server: HIDP does not match current registered value")
    if rec_u["status"] != ACTIVE:
        raise ValueError("Server: user account is not active (revoked)")
    L("HIDP == HIDP_cur and status = Active")
    exp_d = server.devices.get(DID_s)
    if exp_d is None or exp_d < int(time.time()):
        raise ValueError("Server: device not certified or certificate expired")
    L("Device is certified and certificate is valid")
    CERT_ss = to_scalar(h(HIDP_ss, server.sk)) * server.PK
    if h(DID_s, C2_s, C3, CERT_ss, TS1) != C4:
        raise ValueError("Server: C4 verification failed")
    L("C4 verification: SUCCESS")

    n2, TS2 = rand_scalar(), ts_now()
    cert_ds = server._cert_ds(DID_s, exp_d)          # recomputed from exp_d
    C5 = n2 * P
    C6 = (n2 * cert_ds % _n) * P
    C7 = xor(C2_s.to_bytes(), h1(C6, TS2))             # 320 bit
    C8 = h(DID_s, C2_s, C5, C6, TS2)
    L(f"TS2={TS2}\nC5={C5.short()}\nC6={C6.short()}\nC7={C7.hex()[:32]}…\nC8={C8.hex()[:32]}…")
    L("Server -> Device : (C5, C7, C8, TS2)")

    # ---------- 3. IoT device authentication ----------
    mark("server_auth")
    L("\n===== 3. DEVICE AUTHENTICATION =====")
    if not fresh(TS2): raise ValueError("Device: TS2 not fresh")
    C6_s = device.cert_ds * C5
    C2_ss = Point.from_bytes(xor(C7, h1(C6_s, TS2)))
    if h(device.did, C2_ss, C5, C6_s, TS2) != C8:
        raise ValueError("Device: C8 verification failed")
    L("C8 verification: SUCCESS (C6* == C6, C2** recovered)")

    n3, TS3 = rand_scalar(), ts_now()
    C9 = n3 * server.PK
    C10 = n3 * C2_ss
    SK_D = h(C2_ss, C9, C10, TS3)
    C11 = h(C2_ss, C9, C10, device.did, TS3)
    C12 = h(C11, C2_ss, TS2, TS3, C9)
    L(f"TS3={TS3}\nC9={C9.short()}\nC10={C10.short()}\nC11={C11.hex()[:32]}…\nC12={C12.hex()[:32]}…")
    L("Device -> Server : (C9, C11, C12, TS3)")

    # ---------- 4. Server verification ----------
    mark("device_auth")
    L("\n===== 4. SERVER VERIFICATION =====")
    if not fresh(TS3): raise ValueError("Server: TS3 not fresh")
    if h(C11, C2_s, TS2, TS3, C9) != C12:
        raise ValueError("Server: C12 verification failed")
    L("C12 verification: SUCCESS")
    L("Server -> User : (C9, C11, TS3)")

    # ---------- 5. User session key ----------
    mark("server_verify")
    L("\n===== 5. USER SESSION KEY =====")
    if not fresh(TS3): raise ValueError("User: TS3 not fresh")
    C10_s = n1 * C9
    SK_U = h(C2, C9, C10_s, TS3)
    if h(C2, C9, C10_s, DID, TS3) != C11:
        raise ValueError("User: C11 verification failed")
    L("C11 verification: SUCCESS")

    mark("user_key")
    if tm is not None:
        for (_, t0), (name, t1) in zip(_marks, _marks[1:]):
            tm[name] = t1 - t0
    L("\n===== SESSION KEYS =====")
    L(f"SKey_D = {SK_D.hex()}")
    L(f"SKey_U = {SK_U.hex()}")
    L(f"KEYS MATCH: {SK_D == SK_U}")
    return SK_D == SK_U


# =====================================================================
# GUI
# =====================================================================
def main():
    import tkinter as tk
    from tkinter import ttk, messagebox

    class GUI:
        def __init__(self, root):
            root.title("AIEHIS Authentication & Key Agreement Laboratory")
            root.geometry("1150x700")
            self.server, self.user, self.device = Server(), None, None

            main = ttk.Frame(root, padding=12); main.pack(fill="both", expand=True)
            left = ttk.Labelframe(main, text="Protocol Inputs", padding=10)
            left.pack(side="left", fill="y", padx=(0, 10))

            ub = ttk.Labelframe(left, text="User Registration (U)", padding=10)
            ub.pack(fill="x", pady=(0, 10))
            self.e_uid = self._field(ub, "User Identity (U_ID)")
            self.e_pw = self._field(ub, "User Password (U_PW)", show="*")
            self.e_bio = self._field(ub, "Biometric Input (U_Bio)")
            ttk.Button(ub, text="Register User", command=self.reg_user).pack(fill="x")

            db = ttk.Labelframe(left, text="IoT Device Registration (D)", padding=10)
            db.pack(fill="x", pady=(0, 10))
            self.e_did = self._field(db, "Device Identifier (D_ID)")
            ttk.Button(db, text="Register Device", command=self.reg_dev).pack(fill="x")

            ab = ttk.Labelframe(left, text="Login & Authentication", padding=10)
            ab.pack(fill="x")
            ttk.Label(ab, text="Login credentials (may differ from registration):").pack(anchor="w")
            self.l_uid = self._field(ab, "U_ID*")
            self.l_pw = self._field(ab, "U_PW*", show="*")
            self.l_bio = self._field(ab, "U_Bio*")
            ttk.Button(ab, text="Run AIEHIS Authentication", command=self.run).pack(fill="x", pady=2)
            ttk.Button(ab, text="Replay attack test (stale TS1)",
                       command=lambda: self.run(tamper="replay")).pack(fill="x", pady=2)
            ttk.Button(ab, text="Revoke / Re-activate user",
                       command=self.toggle_status).pack(fill="x", pady=2)

            right = ttk.Labelframe(main, text="Protocol Execution Log", padding=10)
            right.pack(side="right", fill="both", expand=True)
            self.log = tk.Text(right, font=("Consolas", 10), wrap="word")
            self.log.pack(fill="both", expand=True)

        def _field(self, parent, label, show=None):
            ttk.Label(parent, text=label).pack(anchor="w")
            e = ttk.Entry(parent, width=30, show=show or "")
            e.pack(fill="x", pady=(0, 6))
            return e

        def L(self, s):
            self.log.insert("end", s + "\n"); self.log.see("end")

        def reg_user(self):
            uid, pw, bio = (self.e_uid.get().strip(), self.e_pw.get().strip(), self.e_bio.get().strip())
            if not (uid and pw and bio):
                return messagebox.showwarning("Input Error", "Please fill all user fields.")
            self.user = User(uid, pw, bio); self.user.register(self.server)
            self.L("=== USER REGISTERED ===")
            self.L(f"HIDP_U  : {self.user.HIDP.hex()}")
            self.L(f"CERT_us : {self.user.CERT_card.short()}")
            self.L(f"Status  : Active (0b001), version v_U = {self.user.v}\n")

        def reg_dev(self):
            did = self.e_did.get().strip()
            if not did:
                return messagebox.showwarning("Input Error", "Please enter Device ID.")
            self.device = Device(did); self.device.register(self.server)
            self.L("=== DEVICE REGISTERED ===")
            self.L(f"D_ID    : {self.device.did.hex()}  ({self.device.name})")
            self.L(f"cert_ds : {hex(self.device.cert_ds)}")
            self.L(f"exp_d   : {self.device.exp_d}\n")

        def toggle_status(self):
            if not self.user:
                return messagebox.showwarning("Missing Registration", "Register a user first.")
            rec = self.server.users[self.user.HIDP]
            new = REVOKED if rec["status"] == ACTIVE else ACTIVE
            self.server.set_status(self.user.HIDP, new)
            self.L(f"*** User status set to {STATUS_NAME[new]} ({new:03b}) ***")

        def run(self, tamper=None):
            if not self.user or not self.device:
                return messagebox.showwarning("Missing Registration",
                                              "Please register both user and device first.")
            # use login credentials if provided, else registered ones
            u = User(self.l_uid.get().strip() or self.user.uid,
                     self.l_pw.get().strip() or self.user.pw,
                     self.l_bio.get().strip() or self.user.bio)
            u.tau, u.P1, u.R_P, u.HIDP = self.user.tau, self.user.P1, self.user.R_P, self.user.HIDP
            try:
                run_protocol(u, self.device, self.server, self.L, tamper)
            except ValueError as e:
                self.L(f"\n!!! AUTHENTICATION REJECTED: {e}\n")

    root = tk.Tk()
    GUI(root)
    root.mainloop()


def selftest():
    assert P.on_curve() and (_n * P) == Point(), "curve check failed"
    s = Server(); u = User("alice", "pw123", "bio-A"); d = Device("dev-01")
    u.register(s); d.register(s)
    assert run_protocol(u, d, s, print)
    bad = User("alice", "wrong", "bio-A")
    bad.tau, bad.P1, bad.R_P, bad.HIDP = u.tau, u.P1, u.R_P, u.HIDP
    for case in ("bad-pw", "replay", "revoked"):
        try:
            if case == "bad-pw": run_protocol(bad, d, s, lambda x: None)
            elif case == "replay": run_protocol(u, d, s, lambda x: None, tamper="replay")
            else:
                s.set_status(u.HIDP, REVOKED); run_protocol(u, d, s, lambda x: None)
            print("UNEXPECTED ACCEPT:", case)
        except ValueError as e:
            print(f"[{case}] rejected as expected: {e}")


if __name__ == "__main__":
    import sys
    selftest() if "--selftest" in sys.argv else main()
