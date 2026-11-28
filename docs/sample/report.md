# External attack surface report: vulnweb.com

Generated on 2026-11-28 from the project files (milestones 1 to 4).

## 1. Summary

- Names collected from public sources: **112** (after removing duplicates)
- Names that exist in DNS: **9**
- Hosts that answered a web request: **4**
- Findings: **0 Critical**, **2 High**, **1 Medium**, **7 Low**

## 2. Discovery sources

| Source | Names returned | Real (alive) | Share real |
|---|---|---|---|
| subfinder | 15 | 7 | 47% |
| amass | 8 | 8 | 100% |
| crtsh | 0 | 0 | n/a |
| wayback | 103 | 7 | 7% |

## 3. Asset inventory

| Host | IP | Status | Server | Technologies | Title |
|---|---|---|---|---|---|
| admin.vulnweb.com | 18.215.71.186 | no web response |  |  |  |
| localhost.vulnweb.com | 127.0.0.1 | loopback |  |  |  |
| rest.vulnweb.com | 18.215.71.186 | reachable | Apache/2.4.25 (Debian) | Apache HTTP Server:2.4.25;Debian;PHP:7.1.26 | Invicti Vulnerable REST API |
| testasp.vulnweb.com | 44.238.29.244 | reachable | Microsoft-IIS/8.5 | DreamWeaver;IIS:8.5;Microsoft ASP.NET;Windows Server | acuforum forums |
| testaspnet.vulnweb.com | 44.238.29.244 | reachable | Microsoft-IIS/8.5 | IIS:8.5;Microsoft ASP.NET:2.0.50727;Microsoft Visual Studio;Windows Server | acublog news |
| testhtml5.vulnweb.com | 44.228.249.3 | no web response |  |  |  |
| testphp.vulnweb.com | 44.228.249.3 | reachable | nginx | nginx;PHP:8.2.1 | Home of Acunetix Art |
| vulnweb.com | 44.228.249.3 | no web response |  |  |  |
| www.vulnweb.com | 44.228.249.3 | no web response |  |  |  |

## 4. Ranked findings

| ID | Severity | Score | Assets | Finding | Recommended action |
|---|---|---|---|---|---|
| F01 | High | 16 | rest, testasp, testaspnet | Unsupported software versions (ASP.NET 2.0, IIS 8.5, PHP 7.1.26) | Update or replace the components; isolate them until then |
| F02 | High | 12 | rest, testasp, testaspnet | No HTTPS: pages are served over plain HTTP | Enable HTTPS and redirect all traffic to it |
| F03 | Medium | 8 | rest, testasp, testaspnet | No protective HTTP headers (CSP, X-Frame-Options, X-Content-Type-Options, HSTS) | Add the headers in the server configuration |
| F04 | Low | 4 | rest, testasp, testaspnet, testphp | Exact software versions announced in Server and X-Powered-By headers | Hide or generalize version banners |
| F05 | Low | 4 | rest.vulnweb.com | API documentation and authentication methods publicly visible and indexed | Restrict documentation to authorized users and block indexing |
| F06 | Low | 4 | localhost | DNS record pointing to the loopback address 127.0.0.1 | Remove the record |
| F07 | Low | 4 | testphp.vulnweb.com | Text file ipaddresses.txt publicly indexed (content not reviewed) | Review the content; remove or restrict it if not needed |
| F08 | Low | 4 | admin, testhtml5, vulnweb.com, www | Names resolve in DNS but give no web response (possible forgotten or restricted assets) | Confirm the status of each host and remove unused DNS records |
| F09 | Low | 4 | all hosts | Several hostnames share one server, so one compromise can affect several sites | Separate critical applications onto different servers |
| F10 | Low | 3 | all hosts | Public third-party pages list the domain and describe its technologies | Monitor public mentions and avoid exposing internal details |

## 5. Priority actions

1. **F01 (High)**: Update or replace the components; isolate them until then. Affects: rest, testasp, testaspnet.
2. **F02 (High)**: Enable HTTPS and redirect all traffic to it. Affects: rest, testasp, testaspnet.
3. **F03 (Medium)**: Add the headers in the server configuration. Affects: rest, testasp, testaspnet.

## 6. Footprint map

![Footprint map](footprint.png)

## Limits

Results reflect what was visible from one connection at the time of testing. Ratings are judgments on a simple impact x likelihood scale. No exploitation was attempted.
