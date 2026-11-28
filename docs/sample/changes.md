# Changes for vulnweb.com

Run: 2026-11-28_183734

- New host: admin.vulnweb.com (18.215.71.186, no web response)
- rest.vulnweb.com: protective headers added (strict-transport-security)
- testphp.vulnweb.com: status changed 'no web response' -> 'reachable'
- testphp.vulnweb.com: server banner changed (none -> nginx)
- testphp.vulnweb.com: detected technologies changed (added PHP:8.2.1, nginx)
- testphp.vulnweb.com: HTTPS now available
- Finding F04: affected assets changed (was: rest, testasp, testaspnet; now: rest, testasp, testaspnet, testphp)
- Finding F08: affected assets changed (was: 4 hosts on 44.228.249.3; now: admin, testhtml5, vulnweb.com, www)
