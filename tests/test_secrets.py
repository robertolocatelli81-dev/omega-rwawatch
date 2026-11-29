#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A secret given to the watcher does not come out of it (0.3.1; 2026-11-28).

Census (grep of rwawatch.py, rwawatch_agents.py, rwawatch_orchestrator.py and tools/, 2026-11-28; TestCensus fixes it):
  endpoints  RPC (seven EVM chains), SOLANA_RPC, APTOS_API, STELLAR_HORIZON, DISCOVERY (explorers), the ARCHIVE_NODES of
             tools/record_vectors.py, core.SOLANA_RPC in tools/reconstruct_squads.py: an operator who uses a provider
             puts its key there, in the path, the query or the user info of the URL
  keys       the Ed25519 seed file (RWAWATCH_SIGNING_SEED, default ~/.config/omega-rwawatch/signing.seed) and the
             ML-DSA-65 key file (RWAWATCH_PQ_KEY), read by the optional evidence pack; the two variables hold PATHS
  nothing else: no other environment variable, no argument, no prompt, no header but Content-Type, User-Agent, Accept.

Every endpoint is given a canary key in each place a URL can carry it, the network is faked (no request leaves the
machine), and the canary is searched in what comes out: the snapshot, the memory and the latest record of a cycle, the
evidence "why", standard output and error. The search looks for the key raw, as any 12-character piece, in hex, HEX,
decimal, base64 and base64url at each offset; TestTheSearch is its positive control. On 0.3.0 (7a69055) the tests
marked "fails on 0.3.0" fail."""
import base64
import contextlib
import copy
import errno
import gc
import hashlib
import io
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import rwawatch as core                     # noqa: E402
import rwawatch_orchestrator as orch        # noqa: E402
import test_rwawatch as T                   # noqa: E402  (its fakes; a module, so its tests are not collected twice)

KEY = hashlib.sha256(b"omega-rwawatch test_secrets canary").hexdigest()[:32]      # a provider key's form, not anyone's
SEED = hashlib.sha256(b"seed" + KEY.encode()).digest()
CANARIES = (KEY.encode(), SEED)
HOST = "rpc.provider.example"
URLS = ("https://%s/v2/%s" % (HOST, KEY), "https://%s/?apikey=%s" % (HOST, KEY), "https://%s/rpc#%s" % (HOST, KEY),
        "https://%s/x?a=1&key=%s#f" % (HOST, KEY), "https://u:%s@%s/" % (KEY, HOST), "https://%s@%s/" % (KEY, HOST),
        "https://%s:@%s/" % (KEY, HOST), "HTTPS://u:%s@%s:8545/" % (KEY, HOST), "https://u:%s@[::1]:8545/" % KEY,
        "https://%s:%s/" % (HOST, KEY), "https://%s:99999/%s" % (HOST, KEY), "http://[%s]/" % KEY,
        "http://[fe80::1%%%s]/" % KEY, "https://%s%s.%s/" % (KEY, KEY, HOST), "https://%s/ %s" % (HOST, KEY),
        "https://%s/\x00%s" % (HOST, KEY), "https://%s/\\@%s" % (HOST, KEY), "ftp://u:%s@%s/" % (KEY, HOST),
        "x%s://%s/" % (KEY, HOST), KEY)


def forms(secret):
    out = {"raw": secret, "hex": secret.hex().encode(), "HEX": secret.hex().upper().encode(),
           "decimal": str(int.from_bytes(secret, "big")).encode()}
    for k in range(3):          # base64 of the secret inside a longer text: what depends on the secret alone, at each offset
        whole = base64.b64encode(b"\0" * k + secret + b"\0" * ((3 - (k + len(secret)) % 3) % 3))
        part = whole[(k * 8 + 5) // 6:(k + len(secret)) * 8 // 6]
        out["base64+%d" % k], out["base64url+%d" % k] = part, part.replace(b"+", b"-").replace(b"/", b"_")
    for name, text in (("raw", secret), ("hex", secret.hex().encode())):   # a message cut at a length keeps a piece
        for i in range(0, len(text) - 12 + 1):
            out["%s[%d:]" % (name, i)] = text[i:i + 12]
    return out


def found(secret, *outputs):
    blob = b"\n".join(o if isinstance(o, bytes) else str(o).encode("utf-8", "surrogatepass") for o in outputs)
    blob += b"\n" + blob.replace(b"\\/", b"/")      # JSON may escape the slash
    return sorted(n for n, f in forms(secret).items() if f in blob)


@contextlib.contextmanager
def endpoints(url):
    """every endpoint of the watcher set to `url` (the explorers keep their kind)"""
    saved = (dict(core.RPC), core.SOLANA_RPC, core.APTOS_API, core.STELLAR_HORIZON, dict(core.DISCOVERY))
    core.RPC.update({c: url for c in core.RPC})
    core.SOLANA_RPC = core.APTOS_API = core.STELLAR_HORIZON = url
    core.DISCOVERY.update({c: (kind, url) for c, (kind, _) in saved[4].items()})
    try:
        yield
    finally:
        core.RPC.clear()
        core.RPC.update(saved[0])
        core.SOLANA_RPC, core.APTOS_API, core.STELLAR_HORIZON = saved[1:4]
        core.DISCOVERY.clear()
        core.DISCOVERY.update(saved[4])


def closed(ex):
    ex.close()          # an HTTPError left open would print its message (here the canary) when collected, from 3.14
    return ex


class _Resp:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, *a):
        return self.body


REAL_URLOPEN = urllib.request.urlopen


class HostileNetwork:
    """urlopen faked: every request is answered with the URL it was sent to, in the error or in the node's text. In
    mode "real" the library's own urlopen runs and the connection is refused at the socket: no request leaves."""
    MODES = ("real", "oserror", "urlerror", "httperror", "rpc_error", "text")

    def __init__(self, mode):
        self.mode, self.calls = mode, []

    def __call__(self, req, *a, **k):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        self.calls.append(url)
        if self.mode == "real":
            return REAL_URLOPEN(req, *a, **k)
        if self.mode == "oserror":
            raise OSError(errno.ECONNREFUSED, "cannot reach " + url)
        if self.mode == "urlerror":
            raise urllib.error.URLError(OSError(errno.ETIMEDOUT, "timed out on " + url))
        if self.mode == "httperror":
            raise urllib.error.HTTPError(url, 401, "Unauthorized: " + url, {}, io.BytesIO(url.encode()))
        if self.mode == "rpc_error":
            return _Resp(json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "bad key in " + url},
                                     "message": url}).encode())
        return _Resp(("not json: " + url).encode())


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="rwsec-")
        self.addCleanup(shutil.rmtree, self.d, True)
        saved = (urllib.request.urlopen, core.time.sleep, core._sol_account, core.rpc, core._post_json, core._get_json,
                 socket.create_connection)

        def restore():
            (urllib.request.urlopen, core.time.sleep, core._sol_account, core.rpc, core._post_json, core._get_json,
             socket.create_connection) = saved
        self.addCleanup(restore)
        core.time.sleep = lambda s: None

        def refuse(*a, **k):                  # no test reaches a network: the socket is refused before any lookup
            raise ConnectionRefusedError(errno.ECONNREFUSED, "refused by the test")
        socket.create_connection = refuse

    def none(self, what, *outputs):
        left = []
        for base, _, files in os.walk(self.d):
            for n in files:
                p = os.path.join(base, n)
                if os.path.abspath(p) not in (os.path.abspath(orch.KEY_PATH), os.path.abspath(orch.PQ_KEY_PATH)):   # inputs
                    with open(p, "rb") as f:
                        left.append(f.read())
        for c in CANARIES:
            self.assertEqual(found(c, *outputs, *left), [], what)

    def captured(self, fn, *a, **k):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                r = fn(*a, **k)
            except BaseException as e:  # noqa: BLE001 - the exception is an output too
                r = "%s: %s %r" % (type(e).__name__, e, e.args)
        return r, out.getvalue(), err.getvalue()


class TestTheSearch(Base):
    """Positive control of the search, and of a watcher that writes its endpoint."""

    def test_every_form(self):
        s = KEY.encode()
        for name, text in (("raw", b"x" + s), ("hex", s.hex().encode()), ("base64+0", base64.b64encode(s)),
                           ("base64+1", base64.b64encode(b"{" + s)), ("base64url+2", base64.urlsafe_b64encode(b"ab" + s)),
                           ("raw[9:]", s[9:21]), ("decimal", str(int.from_bytes(s, "big")).encode())):
            self.assertIn(name, found(s, text), name)
        self.assertEqual(found(s, b"nothing", hashlib.sha256(s).hexdigest()), [])

    def test_a_record_with_the_url_is_found(self):
        self.assertTrue(found(KEY.encode(), json.dumps({"rpc": URLS[0]})))
        self.assertTrue(found(KEY.encode(), "OSError: cannot reach " + URLS[1][:60]))
        with open(os.path.join(self.d, "leak.json"), "w") as f:
            f.write(URLS[3])
        with self.assertRaises(AssertionError):
            self.none("a file left in the folder")


class TestWhere(unittest.TestCase):
    def test_scheme_host_port_only(self):
        for url, want in (("https://%s/v2/%s" % (HOST, KEY), "https://" + HOST), ("http://127.0.0.1:8545/?k=" + KEY, "http://127.0.0.1:8545"),
                          ("https://u:%s@%s:8443/x#%s" % (KEY, HOST, KEY), "https://%s:8443" % HOST),
                          ("http://[::1]:99/" + KEY, "http://[::1]:99"), ("http://[fe80::1%%%s]/" % KEY, "http://[fe80::1]"),
                          ("http://[%s]/" % KEY, "?"), ("https://%s:99999/%s" % (HOST, KEY), "?"), ("https://%s:%s/" % (HOST, KEY), "?"),
                          ("https://%s%s.%s/" % (KEY, KEY, HOST), "https://<64 characters>.rpc.provider.example"),
                          ("https://%s.%s/" % ("a" * 32, HOST), "https://%s.%s" % ("a" * 32, HOST)),
                          ("ftp://%s/" % HOST, "?"), (KEY, "?"), (None, "?"), (b"https://h/", "?")):
            self.assertEqual(core.where(url), want, url)

    def test_an_error_is_written_by_type_and_code(self):
        url = URLS[0]
        # the system's own name of the code: ECONNREFUSED on POSIX, WSAECONNREFUSED on Windows (errno.errorcode)
        self.assertIn(errno.errorcode[errno.ECONNREFUSED], ("ECONNREFUSED", "WSAECONNREFUSED"))
        for ex, want in ((OSError(errno.ECONNREFUSED, url), "ConnectionRefusedError " + errno.errorcode[errno.ECONNREFUSED]),
                         (urllib.error.URLError(OSError(errno.ETIMEDOUT, url)), "URLError " + errno.errorcode[errno.ETIMEDOUT]),
                         (urllib.error.URLError(url), "URLError"),
                         (closed(urllib.error.HTTPError(url, 401, url, {}, io.BytesIO())), "HTTPError 401"),
                         (core._rpc_error("eth_call", {"code": True, "message": url}), "RpcError: eth_call"),
                         (core._rpc_error("eth_call", {"code": int(KEY, 16), "message": url}), "RpcError: eth_call"),
                         (core._rpc_error("eth_call", {"code": -10 ** 6, "message": url}), "RpcError: eth_call"),
                         (core._rpc_error("eth_call", {"code": 999999, "message": url}), "RpcError: eth_call (JSON-RPC error 999999)"),
                         (type("E", (Exception,), {"code": True})(url), "E"),
                         (core._rpc_error("eth_call", {"code": -32000, "message": url}), "RpcError: eth_call (JSON-RPC error -32000)"),
                         (core._rpc_error("eth_call", {"code": 3, "message": "execution reverted " + url}),
                          "RpcError: eth_call (JSON-RPC error 3) reverted"),
                         (core._rpc_error("getSlot", url), "RpcError: getSlot"),
                         (core.RpcError(url), "RpcError"), (ValueError(url), "ValueError"), (KeyError(url), "KeyError")):
            self.assertEqual(core._why(ex), want)

    def test_a_host_out_of_grammar_is_not_written(self):
        for host in ("a b", "a\\b", "a;b", "a,b", "a!b", "a$b", "a'b", "a(b", "a*b", "a+b", "a=b", "a&b", "a~b", "a|b", "a<b", "a%41b"):
            self.assertEqual(core.where("https://%s/" % host), "?", host)
        self.assertEqual(core.where("https://%s:0/%s" % (HOST, KEY)), "https://%s:0" % HOST)      # the port as given, 0 too
        for url, want in (("http://[v1.%s]/" % KEY[:20], "?"), ("http://[0:0:0:0:0:0:0:1]:8545/", "http://[::1]:8545"),
                          (["https://h/"], "?"), (bytearray(b"http://h/"), "?"), ({"a": 1}, "?"), (5, "?")):
            self.assertEqual(core.where(url), want, url)

    def test_the_default_endpoints_are_written_as_they_are(self):
        for url in list(core.RPC.values()) + [core.SOLANA_RPC, core.APTOS_API.rsplit("/", 1)[0], core.STELLAR_HORIZON]:
            self.assertEqual(core.where(url), url)
            self.assertEqual(core._endpoint(url), url)


class TestEndpoints(Base):
    def test_a_url_with_user_info_or_out_of_grammar_is_refused_before_the_network(self):
        """fails on 0.3.0: the request was sent (user info, a space, a NUL) and the error repeated the URL"""
        refused = URLS[4:12] + URLS[14:16] + URLS[17:]     # user info, port, brackets, space, NUL, scheme, no URL
        for url in refused:
            net = HostileNetwork("oserror")
            urllib.request.urlopen = net
            for name, fn in (("rpc", lambda: core.rpc("ethereum", "eth_chainId", [])),
                             ("_post_json", lambda: core._post_json(url, "getSlot", [])),
                             ("_http_json", lambda: core._http_json(url))):
                with endpoints(url), self.subTest(url=url[:40], via=name):
                    r = self.captured(fn)
                    self.assertEqual(net.calls, [])
                    self.assertTrue(r[0].startswith("ValueError: "), r[0])
                    self.none(name, *r)

    def test_a_control_or_non_ascii_character_is_refused_before_the_network(self):
        for ch in ("\x7f", "\t", "\n", "\r", "\x1f", "\x80", "\xe9", "\u2028", "\uff0f"):
            for url in ("https://%s/%s%s" % (HOST, ch, KEY), "https://%s%s/%s" % (HOST, ch, KEY), "https://%s/?k=%s%s" % (HOST, KEY, ch)):
                urllib.request.urlopen = net = HostileNetwork("oserror")
                for name, fn in (("rpc", lambda: core.rpc("ethereum", "eth_chainId", [])),
                                 ("_post_json", lambda: core._post_json(url, "getSlot", [])),
                                 ("_http_json", lambda: core._http_json(url))):
                    with endpoints(url), self.subTest(ch=repr(ch), via=name):
                        r = self.captured(fn)
                        self.assertEqual(net.calls, [])
                        self.assertTrue(r[0].startswith("ValueError: "), r[0])
                        self.none(name, *r)

    def test_a_refusal_carries_no_other_exception(self):
        for url in ("https://[%s" % KEY, "https://%s:%s/" % (HOST, KEY), "https://%s@\u2100/" % KEY, None, 5, b"https://h/"):
            with self.assertRaises(ValueError) as c:
                core._endpoint(url)
            self.assertTrue(c.exception.__context__ is None or c.exception.__suppress_context__, url)
            self.assertEqual(found(KEY.encode(), str(c.exception), repr(c.exception.args)), [])

    def test_a_node_error_on_solana_is_written_by_method_and_code(self):
        urllib.request.urlopen = HostileNetwork("rpc_error")
        with endpoints(URLS[0]):
            r = core.read_solana([x for x in core.NONEVM_REGISTRY if x["chain"] == "solana"], now=1)
        self.assertEqual((r["assessed"], r["reason"]), (False, "RpcError: getGenesisHash (JSON-RPC error -32000)"))

    def test_the_tools_print_nothing_of_the_key(self):
        """the recorder and the Squads replay on a hostile network: what they print, raise and leave on disk"""
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        self.addCleanup(sys.path.remove, os.path.join(ROOT, "tools"))
        import importlib
        import time
        import warnings
        rv, rs = importlib.import_module("record_vectors"), importlib.import_module("reconstruct_squads")
        saved = (rv.ARCHIVE_NODES, rv.OUT, rs.RPC, dict(core.RPC), time.sleep)

        def restore():
            rv.ARCHIVE_NODES, rv.OUT, rs.RPC = saved[:3]
            core.RPC.clear()
            core.RPC.update(saved[3])
            time.sleep = saved[4]
        self.addCleanup(restore)
        time.sleep = lambda s: None
        reached = 0
        for url in URLS[:4]:
            for mode in HostileNetwork.MODES:
                urllib.request.urlopen = net = HostileNetwork(mode)
                rv.ARCHIVE_NODES, rv.OUT, rs.RPC = (url, url), os.path.join(self.d, "vectors"), url
                for name, fn in (("record_vectors", lambda: rv.main([next(iter(rv.VECTORS))])),
                                 ("reconstruct_squads", lambda: rs.rpc("getSlot", []))):
                    with self.subTest(tool=name, url=url[:40], mode=mode), warnings.catch_warnings(record=True) as w:
                        warnings.simplefilter("always")
                        r = self.captured(fn)
                        gc.collect()
                        self.assertRegex(r[0], "^SystemExit: ", r[0])
                        if (name, mode) == ("reconstruct_squads", "rpc_error"):
                            self.assertIn("getSlot failed: RpcError: getSlot (JSON-RPC error -32000)", r[0])
                        self.none(name, *r, *[str(x.message) for x in w])
                reached += bool(net.calls)
        self.assertEqual(reached, 4 * len(HostileNetwork.MODES))
        url = URLS[0]
        self.assertEqual(rv._error("eth_call", core._rpc_error("eth_call", {"code": -32000, "message": url})),
                         "RpcError: eth_call (JSON-RPC error -32000)")
        self.assertEqual(rv._error("eth_call", core._rpc_error("eth_call", {"code": 3, "message": "execution reverted " + url})),
                         "eth_call: execution reverted")
        urllib.request.urlopen = net = HostileNetwork("oserror")       # an endpoint refused: said as it is, not retried
        rs.RPC = URLS[4]
        r = self.captured(rs.rpc, "getSlot", [])
        self.assertTrue(r[0].startswith("ValueError: an endpoint URL with user info is refused"), r[0])
        self.assertEqual(net.calls, [])
        self.none("refused", *r)

    def test_a_snapshot_on_a_hostile_network_says_nothing_of_the_key(self):
        """fails on 0.3.0: the reasons carried str() of the exception and the node's text, which repeat the URL"""
        reached = 0
        for url in URLS:
            for mode in HostileNetwork.MODES:
                urllib.request.urlopen = net = HostileNetwork(mode)
                with endpoints(url), self.subTest(url=url[:40], mode=mode):
                    r = self.captured(core.snapshot)
                    self.assertIsInstance(r[0], dict, r[0])
                    self.assertTrue(r[0]["signal"]["chains_not_assessed"])
                    reached += bool(net.calls)
                    self.none("snapshot", json.dumps(r[0]), *r[1:])
        self.assertEqual(reached, 7 * len(HostileNetwork.MODES))       # the 7 URLs not refused did reach the fake network

    def test_the_endpoint_written_into_a_reading_is_its_host(self):
        """fails on 0.3.0: `rpc` was the URL as given, path, query and user info included"""
        sol = [x for x in core.NONEVM_REGISTRY if x["chain"] == "solana"]
        apt = [x for x in core.NONEVM_REGISTRY if x["chain"] == "aptos"]
        xlm = [dict(x, expected_owner="x") for x in core.NONEVM_REGISTRY if x["chain"] == "stellar"]
        for url, want in [(u, "https://" + HOST) for u in URLS[:4]] + [(URLS[13], "https://<64 characters>." + HOST)]:
            with endpoints(url):
                core.rpc = T.FakeNode(True)
                core._post_json = T.TestNonEvm._sol()
                readings = [core.read_chain("arbitrum", T.ENTRY, now=T.NOW, discovery=False),
                            core.read_solana(sol, now=1_000_010)]
                core._get_json = T.TestNonEvm._apt()
                readings.append(core.read_aptos(apt, now=1_000_005))
                core._get_json = T.TestDiamondStellarMultiToken._xlm()
                readings.append(core.read_stellar(xlm, now=1_000_010))
                with self.subTest(url=url[:40]):
                    self.assertEqual([c["assessed"] for c in readings], [True] * 4, readings)
                    self.assertEqual({c["rpc"] for c in readings}, {want})
                    self.none("readings", json.dumps(readings))

    def test_a_cycle_writes_nothing_of_the_key(self):
        """fails on 0.3.0: memory and latest record carried the reasons above"""
        sandbox(self)
        for url in URLS[:6]:
            urllib.request.urlopen = HostileNetwork("rpc_error")
            with endpoints(url), self.subTest(url=url[:40]):
                r = self.captured(orch.run_cycle, evidence=False)
                self.assertIsInstance(r[0], dict, r[0])
                self.none("cycle", json.dumps(r[0]), *r[1:])


class TestEvidenceKeys(Base):
    def cycle(self):
        """one cycle on a fixed snapshot, with the evidence pack: what it returns, prints and writes"""
        snap = T._snap({"ethereum": 1.0})
        return self.captured(orch.run_cycle, snapshot_fn=lambda: copy.deepcopy(snap), evidence=True)

    def test_a_key_file_the_pack_refuses_is_not_repeated(self):
        """the seed file and the ML-DSA key file hold the canary in a form the pack refuses: the cycle says why by type"""
        try:
            import omega_evidence  # noqa: F401
        except ImportError:
            self.skipTest("omega-evidence absent: the pack is not written and the key files are not read")
        sandbox(self)
        for seed in (SEED.hex()[:-2], SEED.hex() + "zz", SEED.hex() + SEED.hex(), "0x" + SEED.hex(), base64.b64encode(SEED).decode()):
            with open(orch.KEY_PATH, "w") as f:
                f.write(seed)
            r = self.cycle()
            with self.subTest(seed=len(seed)):
                self.assertFalse(r[0]["evidence"]["written"], r[0]["evidence"])
                self.none("evidence", json.dumps(r[0]), *r[1:])
        with open(orch.KEY_PATH, "w") as f:
            f.write(SEED.hex())
        for pq in (b"not a key " + SEED, SEED, SEED.hex().encode()):
            with open(orch.PQ_KEY_PATH, "wb") as f:
                f.write(pq)
            r = self.cycle()
            with self.subTest(pq=len(pq)):
                self.assertIn("evidence", r[0])
                self.none("pq key", json.dumps(r[0]), *r[1:])


def sandbox(test):
    """every path of the orchestrator under the test's folder, restored after"""
    names = ("MEMORY", "LATEST", "EVIDENCE_DIR", "KEY_PATH", "PQ_KEY_PATH")
    saved = {n: getattr(orch, n) for n in names}
    test.addCleanup(lambda: [setattr(orch, n, v) for n, v in saved.items()])
    for n, rel in zip(names, ("m.jsonl", "latest.json", "evidence", os.path.join("key", "seed"), os.path.join("key", "pq"))):
        setattr(orch, n, os.path.join(test.d, rel))
    os.makedirs(os.path.join(test.d, "key"))


class TestCensus(unittest.TestCase):
    """The census, fixed: a new place where a secret could enter makes this fail, and the census is redone."""

    def setUp(self):
        self.src = {}
        for n in ["rwawatch.py", "rwawatch_agents.py", "rwawatch_orchestrator.py"] + \
                 [os.path.join("tools", t) for t in sorted(os.listdir(os.path.join(ROOT, "tools"))) if t.endswith(".py")]:
            with open(os.path.join(ROOT, n), encoding="utf-8") as f:
                self.src[n.replace(os.sep, "/")] = f.read()

    def test_environment_and_arguments(self):
        env = set()
        for n, t in self.src.items():
            env |= {(n, m) for m in re.findall(r"""environ\.get\(\s*["']([^"']+)["']""", t)}
            self.assertNotRegex(t, r"getenv|environ\[|\bgetpass\b|\binput\(|add_argument", n)
        self.assertEqual(env, {("rwawatch_orchestrator.py", "RWAWATCH_SIGNING_SEED"), ("rwawatch_orchestrator.py", "RWAWATCH_PQ_KEY")})

    def test_every_request_goes_through_the_endpoint_check_and_sends_no_credential(self):
        for n, t in self.src.items():
            for m in re.finditer(r"urllib\.request\.Request\(([^,)]*)", t):
                self.assertRegex(m.group(1), r"^core\._endpoint\(|^_endpoint\(", n)
            self.assertEqual(len(re.findall(r"urlopen\(", t.replace("def _urlopen(", "").replace("core._urlopen(", "").replace("with _urlopen(", ""))),
                             1 if n == "rwawatch.py" else 0, n)      # one call of the library's urlopen: inside _urlopen
            for h in re.findall(r"headers=(\{[^}]*\})", t):
                self.assertEqual(set(re.findall(r'"([A-Za-z-]+)":', h)) - {"Content-Type", "User-Agent", "Accept"}, set(), n)

    def test_no_exception_text_and_no_endpoint_variable_is_written(self):
        for n, t in self.src.items():
            for i, line in enumerate(t.splitlines(), 1):
                if re.search(r"str\(ex\)|\{ex\}|repr\(ex\)", line):
                    self.assertRegex(line, r'"revert" in str\(ex\)\.lower\(\)', "%s:%d" % (n, i))
            self.assertNotRegex(t, r'"(?:rpc|nodes|url|endpoint)": *(?! |where\(|\[core\.where\()', n)


if __name__ == "__main__":
    unittest.main()
