import argparse, json, sys
from .core import grade_headers, check_mail_auth, check_robots, fetch, overall_score

def main(argv=None):
    p=argparse.ArgumentParser(prog="domainseeker",description="Local domain security check: security headers, SPF/DMARC/DKIM mail auth, robots.txt AI-crawler rules. No third-party endpoint.")
    p.add_argument("domain")
    p.add_argument("--json",action="store_true")
    p.add_argument("--ci",action="store_true",help="exit 2 if overall score below --min-score")
    p.add_argument("--min-score",type=int,default=70)
    args=p.parse_args(argv)
    domain=args.domain.replace("https://","").replace("http://","").strip("/")
    status,headers,_=fetch(f"https://{domain}")
    hg=grade_headers(headers)
    mail=check_mail_auth(domain)
    rstatus,_,robots=fetch(f"https://{domain}/robots.txt")
    rob=check_robots(robots) if rstatus==200 else {"ai_crawlers_blocked":[]}
    lstatus,_,_=fetch(f"https://{domain}/llms.txt")
    score=overall_score(hg["score"],mail["issues"])
    result={"domain":domain,"https_status":status,"headers":hg,"mail_auth":mail,
            "robots":rob,"llms_txt":lstatus==200,"overall_score":score}
    if args.json:
        print(json.dumps(result,indent=2))
    else:
        print(f"DomainSeeker report - {domain}")
        print(f"HTTPS status: {status}")
        print(f"Security headers: {hg['score']}/100  missing: {', '.join(hg['missing']) or 'none'}")
        print(f"SPF: {'yes' if mail['spf'] else 'NO'}  DMARC: {'yes' if mail['dmarc'] else 'NO'}  DKIM selectors: {', '.join(mail['dkim_selectors']) or 'none found'}")
        for i in mail["issues"]: print(f"  mail issue: {i}")
        print(f"AI crawlers blocked in robots.txt: {', '.join(rob['ai_crawlers_blocked']) or 'none'}")
        print(f"llms.txt: {'yes' if result['llms_txt'] else 'no'}")
        print(f"Overall score: {score}/100")
    if args.ci and score<args.min_score:
        print(f"CI gate FAILED: {score} < {args.min_score}")
        return 2
    return 0
if __name__=="__main__":
    sys.exit(main())
