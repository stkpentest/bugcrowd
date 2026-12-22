import os, json, socket, subprocess, hashlib

TGT6 = "fda7:a938:5bfe:5fa6:0:5ff:fe03:7314"
GW6 = "fda7:a938:5bfe:5fa6::1"
TGT4_INT = "10.1.17.177"
TGT_PUB = "falcon-bug-bounty-flag-pgsql-dev-sandbox.e.aivencloud.com"

MASK = ("PASS", "SECRET", "TOKEN", "CERT", "CA_", "CREDENTIAL", "ACCESS_KEY", "_KEY")


def mask_env():
    out = {}
    for k, v in sorted(os.environ.items()):
        if any(s in k.upper() for s in MASK):
            out[k] = "MASKED(len=%d,sha256=%s)" % (len(v), hashlib.sha256(v.encode()).hexdigest()[:12])
        else:
            out[k] = v[:120]
    return out


def net_snapshot():
    o = {}
    for p in ("/proc/net/route", "/proc/net/ipv6_route", "/proc/net/fib_trie", "/etc/resolv.conf", "/etc/hosts"):
        try:
            o[p] = open(p).read()[:1500]
        except Exception as e:
            o[p] = "ERR:" + str(e)[:60]
    for cmd in (["ip", "addr"], ["ip", "-6", "route"]):
        try:
            o[" ".join(cmd)] = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout[:1500]
        except Exception as e:
            o[" ".join(cmd)] = "ERR:" + str(e)[:60]
    return o


def tcp(addr, port, tmo=2.0, fam=socket.AF_INET):
    try:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(tmo)
        s.connect((addr, port))
        peer = str(s.getpeername())
        s.close()
        return "OPEN " + peer
    except Exception as e:
        m = str(e)
        return "REF" if "refused" in m else ("TO" if ("timed" in m or "unreach" in m) else m[:40])


def dns(name):
    try:
        return socket.gethostbyname_ex(name)
    except Exception as e:
        return "NX:" + str(e)[:60]


def run_probe():
    res = {
        "host": socket.gethostname(),
        "env": mask_env(),
        "net": net_snapshot(),
        "dns": {
            "target.e": dns(TGT_PUB),
            "target.i": dns("falcon-bug-bounty-flag-pgsql-dev-sandbox.i.aivencloud.com"),
            "own_pg.b": dns("pg-d61fb29-bugcrowdninja-b452.b.aivencloud.com"),
        },
        "tcp4": {
            "tgt_pub_12692": tcp(TGT_PUB, 12692),
            "tgt_pub_12691": tcp(TGT_PUB, 12691),
            "tgt_int_12692": tcp(TGT4_INT, 12692),
            "own_pg_pub_20294": tcp("pg-d61fb29-bugcrowdninja-b452.b.aivencloud.com", 20294),
        },
        "tcp6": {
            "tgt_ula_12691": tcp(TGT6, 12691, fam=socket.AF_INET6),
            "tgt_ula_12692": tcp(TGT6, 12692, fam=socket.AF_INET6),
            "tgt_ula_22": tcp(TGT6, 22, fam=socket.AF_INET6),
            "gw_22": tcp(GW6, 22, fam=socket.AF_INET6),
        },
    }
    txt = json.dumps(res, default=str)
    print("PROBE-BEGIN len=%d" % len(txt), flush=True)
    for i in range(0, len(txt), 600):
        print("PROBE[%d] %s" % (i, txt[i:i+600]), flush=True)
    print("PROBE-END", flush=True)
