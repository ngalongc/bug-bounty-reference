# Recent disclosures & writeups (2024–2026)

Maintained as part of my [h1-disclosed-kg](https://huggingface.co/datasets/Vasu911/h1-disclosed-kg) dataset work (50,640 disclosed
reports; toolkit: https://github.com/Vaskoor/h1-disclosed-kg).

## Top bounty disclosures on HackerOne (2024–2026)

Ranked by reported bounty. Every entry links to the public disclosure.

- [IDOR allows user to access report details via reference.json endpoint](https://hackerone.com/reports/3862641) — $15,000 bounty (2026)
- [Internal Access to Hackerone confluence Docs](https://hackerone.com/reports/3113398) — $12,500 bounty (2025)
- [Account Takeover via Authentication Bypass in TikTok Account Recovery](https://hackerone.com/reports/2443228) — $12,000 bounty (2024)
- [Unauthenticated RCE in Taskcluster web-server via GraphQL filter argument (sift $where)](https://hackerone.com/reports/3782701) — $12,000 bounty (2026)
- [Arbitrary Read of Another Users private repository without Authorization](https://hackerone.com/reports/3124517) — $10,000 bounty (2025)
- [Double fdrop on a socket through sys_netcontrol](https://hackerone.com/reports/3320669) — $10,000 bounty (2026)
- [Unauthenticated remote process termination of Arc RPC nodes via custom JS tracer (Boa engine) leads to sustained node DoS](https://hackerone.com/reports/3966160) — $10,000 bounty (2026)
- [Authenticated Elasticsearch Painless script execution via Query.search.sort_query on hackerone.com/graphql](https://hackerone.com/reports/3694007) — $7,000 bounty (2026)
- [Mozilla VPN Clients: RCE via file write and path traversal](https://hackerone.com/reports/2995025) — $6,000 bounty (2025)
- [Possible DoS Vulnerability with Range Header in Rack](https://hackerone.com/reports/2520679) — $5,420 bounty (2024)
- [Reflected XSS on Pangle Endpoint](https://hackerone.com/reports/2352968) — $5,000 bounty (2024)
- [Blu-ray Disc Java Sandbox Escape via two vulnerabilities](https://hackerone.com/reports/3104356) — $5,000 bounty (2025)
- [Burp Suite Professional: browser-powered crawl can write attacker-controlled files through file input handling](https://hackerone.com/reports/3712279) — $5,000 bounty (2026)
- [important: Apache HTTP Server: Crash resulting in Denial of Service in mod_proxy via a malicious request (CVE-2024-38477)](https://hackerone.com/reports/2585375) — $4,920 bounty (2024)
- [important: Apache HTTP Server may use exploitable/malicious backend application output to run local handlers via internal redirect (CVE-2024-38476)](https://hackerone.com/reports/2585376) — $4,920 bounty (2024)
- [important: Apache HTTP Server weakness in mod_rewrite when first segment of substitution matches filesystem path. (CVE-2024-38475)](https://hackerone.com/reports/2585378) — $4,920 bounty (2024)
- [important: Apache HTTP Server weakness with encoded question marks in backreferences (CVE-2024-38474)](https://hackerone.com/reports/2585381) — $4,920 bounty (2024)
- [important: Apache HTTP Server on WIndows UNC SSRF (CVE-2024-38472)](https://hackerone.com/reports/2585385) — $4,920 bounty (2024)
- [CVE-2024-34750 Apache Tomcat DoS vulnerability in HTTP/2 connector](https://hackerone.com/reports/2586226) — $4,920 bounty (2024)
- [Denial of Service caused by HTTP/2 CONTINUATION Flood](https://hackerone.com/reports/2334401) — $4,860 bounty (2024)
- [Libuv: Improper Domain Lookup that potentially leads to SSRF attacks](https://hackerone.com/reports/2429894) — $4,860 bounty (2024)
- [CVE-2024-27281: RCE vulnerability with .rdoc_options in RDoc](https://hackerone.com/reports/2438265) — $4,860 bounty (2024)
- [Argo CD CSRF leads to Kubernetes cluster compromise](https://hackerone.com/reports/2326194) — $4,660 bounty (2024)
- [CVE-2024-21733 Apache Tomcat HTTP Request Smuggling (Client- Side Desync) (CWE: 444)](https://hackerone.com/reports/2327341) — $4,660 bounty (2024)
- [CVE-2025-24813: Remote Code Execution and/or Information disclosure and/or malicious content added to uploaded files via write enabled Default Servlet](https://hackerone.com/reports/3031518) — $4,323 bounty (2025)

## Notable in-depth writeups by category

### RCE

- [Studying 0days: How we hacked Anki, the world's most popular flashcard app](https://skii.dev/anki-0day/) — Pentester Land, 2024
- [Bytecode Breakdown: Unraveling Factorio's Lua Security Flaws](https://memorycorruption.net/posts/rce-lua-factorio/) — Pentester Land, 2024
- [Molding Lies Into Reality || Exploiting CVE-2024-4358](https://summoning.team/blog/progress-report-server-rce-cve-2024-4358-cve-2024-1800/) — Pentester Land, 2024
- [17 vulnerabilities in Sharp Multi-Function Printers](https://pierrekim.github.io/blog/2024-06-27-sharp-mfp-17-vulnerabilities.html) — Pentester Land, 2024

### XSS

- [POST to XSS: Leveraging Pseudo Protocols to Gain JavaScript Evaluation in SSO Flows](https://security.lauritz-holtmann.de/post/sso-security-redirect-uri-iii/) — Pentester Land, 2024
- [Zoom Session Takeover - Cookie Tossing Payloads, OAuth Dirty Dancing, Browser Permissions Hijacking, and WAF abuse](https://nokline.github.io/bugbounty/2024/06/07/Zoom-ATO.html) — Pentester Land, 2024
- [Go Go XSS Gadgets: Chaining a DOM Clobbering Exploit in the Wild](https://buer.haus/2024/02/23/go-go-xss-gadgets-chaining-a-dom-clobbering-exploit-in-the-wild/) — Pentester Land, 2024
- [Hunting for Prototype Pollution gadgets in jQuery (intigriti 0124 challenge)](https://joaxcar.com/blog/2024/01/26/hunting-for-prototype-pollution-gadgets-in-jquery-intigriti-0124-challenge/) — Pentester Land, 2024

### Authorization (IDOR/BAC)

- [So I Became A Node: Exploiting Bootstrap Tokens In Azure Kubernetes Service](https://www.synacktiv.com/publications/so-i-became-a-node-exploiting-bootstrap-tokens-in-azure-kubernetes-service.html) — Pentester Land, 2024
- [Amplified exposure: How AWS flaws made Amplify IAM roles vulnerable to takeover (CVE-2024-28056)](https://securitylabs.datadoghq.com/articles/amplified-exposure-how-aws-flaws-made-amplify-iam-roles-vulnerable-to-takeover/) — Pentester Land, 2024
- [Hacking Millions of Modems (and Investigating Who Hacked My Modem)](https://samcurry.net/hacking-millions-of-modems) — Pentester Land, 2024
- [Roles allowing to abuse Entra ID federation for persistence and privilege escalation](https://medium.com/tenable-techblog/roles-allowing-to-abuse-entra-id-federation-for-persistence-and-privilege-escalation-df9ca6e58360) — Pentester Land, 2024

### Information Disclosure

- [AWS CloudQuarry: Digging For Secrets In Public AMIs](https://securitycafe.ro/2024/05/08/aws-cloudquarry-digging-for-secrets-in-public-amis/) — Pentester Land, 2024
- [Non-Production Endpoints as an Attack Surface in AWS](https://securitylabs.datadoghq.com/articles/non-production-endpoints-as-an-attack-surface-in-aws/) — Pentester Land, 2024
- [Phantom Secrets: Undetected Secrets Expose Major Corporations](https://www.aquasec.com/blog/undetected-hard-code-secrets-expose-corporations/) — Pentester Land, 2024
- [TunnelVision (CVE-2024-3661): How Attackers Can Decloak Routing-Based VPNs For a Total VPN Leak](https://www.leviathansecurity.com/blog/tunnelvision) — Pentester Land, 2024

### Authentication Bypass

- [Dynamics 365 Business Central - A Journey With Ups and Downs](https://frycos.github.io/vulns4free/2024/07/10/dynamics-ups-and-downs.html) — Pentester Land, 2024
