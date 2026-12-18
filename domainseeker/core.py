import socket, struct, urllib.request, urllib.error

SECURITY_HEADERS={
 "strict-transport-security":"HSTS forces HTTPS",
 "content-security-policy":"CSP limits script sources",
 "x-frame-options":"clickjacking protection",
 "x-content-type-options":"MIME sniffing protection",
 "referrer-policy":"referrer leakage control",
 "permissions-policy":"browser feature control",
 "cross-origin-opener-policy":"cross-origin isolation",
}
AI_CRAWLERS=["GPTBot","ClaudeBot","PerplexityBot","Google-Extended","CCBot"]

def grade_headers(headers):
    h={k.lower():v for k,v in headers.items()}
    present=[k for k in SECURITY_HEADERS if k in h]
    missing=[k for k in SECURITY_HEADERS if k not in h]
    score=round(100*len(present)/len(SECURITY_HEADERS))
    return {"present":present,"missing":missing,"score":score}

def _dns_query(name, qtype=16, server="8.8.8.8", timeout=3):
    tid=0x1234
    flags=0x0100
    header=struct.pack(">HHHHHH",tid,flags,1,0,0,0)
    q=b""
    for part in name.rstrip(".").split("."):
        q+=bytes([len(part)])+part.encode()
    q+=b"\x00"+struct.pack(">HH",qtype,1)
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); sock.settimeout(timeout)
    try:
        sock.sendto(header+q,(server,53)); data,_=sock.recvfrom(4096)
    finally:
        sock.close()
    return data

def parse_txt_records(data):
    if len(data)<12: return []
    qd,an=struct.unpack(">HH",data[4:8])
    off=12
    def skip_name(off):
        while off<len(data):
            ln=data[off]
            if ln==0: return off+1
            if ln&0xC0==0xC0: return off+2
            off+=ln+1
        return off
    for _ in range(qd):
        off=skip_name(off)+4
    records=[]
    for _ in range(an):
        off=skip_name(off)
        if off+10>len(data): break
        rtype,_,_,rdlen=struct.unpack(">HHIH",data[off:off+10]); off+=10
        rdata=data[off:off+rdlen]; off+=rdlen
        if rtype==16:
            txt=b""; i=0
            while i<len(rdata):
                ln=rdata[i]; txt+=rdata[i+1:i+1+ln]; i+=ln+1
            records.append(txt.decode(errors="replace"))
    return records

def txt_lookup(name, query=_dns_query):
    try:
        return parse_txt_records(query(name))
    except Exception:
        return []

def check_mail_auth(domain, lookup=txt_lookup):
    spf=[r for r in lookup(domain) if r.lower().startswith("v=spf1")]
    dmarc=[r for r in lookup(f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    dkim=[]
    for sel in ("default","google","selector1","selector2","k1","mail"):
        recs=lookup(f"{sel}._domainkey.{domain}")
        if any("v=dkim1" in r.lower() or "p=" in r for r in recs):
            dkim.append(sel)
    issues=[]
    if not spf: issues.append("no SPF record")
    elif spf[0].count("include:")>10: issues.append("SPF has more than 10 includes (lookup limit risk)")
    if not dmarc: issues.append("no DMARC record")
    elif "p=none" in dmarc[0].replace(" ",""): issues.append("DMARC policy is p=none (monitor only)")
    if not dkim: issues.append("no DKIM selector found in common set")
    return {"spf":spf,"dmarc":dmarc,"dkim_selectors":dkim,"issues":issues}

def check_robots(text):
    blocked=[]
    current=[]
    for line in text.splitlines():
        line=line.strip()
        if line.lower().startswith("user-agent:"):
            current=[line.split(":",1)[1].strip()]
        elif line.lower().startswith("disallow:") and line.split(":",1)[1].strip()=="/":
            for ua in current:
                if ua in AI_CRAWLERS: blocked.append(ua)
    return {"ai_crawlers_blocked":sorted(set(blocked))}

def fetch(url, ua="DomainSeeker/1.0", timeout=5):
    req=urllib.request.Request(url,headers={"User-Agent":ua})
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(65536).decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), ""
    except Exception as e:
        return None, {}, str(e)[:200]

def overall_score(header_score, mail_issues):
    return max(0, round(header_score*0.6 + max(0,100-25*len(mail_issues))*0.4))
