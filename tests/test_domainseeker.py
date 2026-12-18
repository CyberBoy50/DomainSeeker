import unittest
from domainseeker.core import grade_headers, check_mail_auth, check_robots, overall_score, parse_txt_records
import struct
class T(unittest.TestCase):
    def test_headers_full(self):
        h={k:"x" for k in ["strict-transport-security","content-security-policy","x-frame-options","x-content-type-options","referrer-policy","permissions-policy","cross-origin-opener-policy"]}
        self.assertEqual(grade_headers(h)["score"],100)
    def test_headers_none(self): self.assertEqual(grade_headers({})["score"],0)
    def test_mail_ok(self):
        fake=lambda n: {"example.com":["v=spf1 -all"],"_dmarc.example.com":["v=DMARC1; p=reject"],"default._domainkey.example.com":["v=DKIM1; p=abc"]}.get(n,[])
        self.assertEqual(check_mail_auth("example.com",lookup=fake)["issues"],[])
    def test_mail_missing(self):
        r=check_mail_auth("example.com",lookup=lambda n:[])
        self.assertEqual(len(r["issues"]),3)
    def test_dmarc_none(self):
        fake=lambda n: ["v=DMARC1; p=none"] if n.startswith("_dmarc") else (["v=spf1 -all"] if n=="example.com" else ["v=DKIM1; p=x"])
        self.assertTrue(any("p=none" in i for i in check_mail_auth("example.com",lookup=fake)["issues"]))
    def test_robots(self):
        r=check_robots("User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /")
        self.assertEqual(r["ai_crawlers_blocked"],["GPTBot"])
    def test_score(self): self.assertEqual(overall_score(100,[]),100)
    def test_parse_txt(self):
        # minimal DNS response: 1 question, 1 TXT answer
        q=b"\x07example\x03com\x00"+struct.pack(">HH",16,1)
        txt=b"v=spf1 -all"
        ans=b"\xc0\x0c"+struct.pack(">HHIH",16,1,300,len(txt)+1)+bytes([len(txt)])+txt
        data=struct.pack(">HHHHHH",0x1234,0x8180,1,1,0,0)+q+ans
        self.assertEqual(parse_txt_records(data),["v=spf1 -all"])
if __name__=="__main__": unittest.main()
