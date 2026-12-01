# References

The sources this kit was shaped by, what each is typically used for, and how the kit relates to it. **Direct**: the kit reads or runs it. **Reference**: case design and citations follow it; nothing is fetched at run time. **Deferred**: complementary, run as a separate step against a throwaway target.

| Source | Typical use | Kit |
|---|---|---|
| [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | Test methodology by phase (WSTG-ATHZ, -SESS, -INPV, …) | Reference: every case cites its WSTG section; [methodology.md](../methodology.md) maps the phases |
| [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) | What a secure implementation looks like, per topic | Reference: "secure when" criteria cite Authorization, Session Management, CSRF Prevention, HTTP Headers, CSP, SSRF Prevention, Secrets Management, Transaction Authorization and others |
| [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) | Risk taxonomy for APIs | Reference: API1, API2, API3, API4, API5, API7 cited by cases |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | Payload lists per vulnerability class | Direct only in throwaway: `THROW-SQLI-PAYLOADS` and `THROW-XSS-PAYLOADS` replay files from `KIT_PAYLOADS_DIR`; deferred otherwise |
| [SecLists](https://github.com/danielmiessler/SecLists) | Wordlists and fuzzing payloads | Direct only in throwaway, as above; deferred otherwise |
| Web Attack Cheat Sheet | Quick attack reference across classes | Reference for case ideas; nothing run |
| Web Pentest Methodology | Phase checklist for a web engagement | Reference: the phase column of [methodology.md](../methodology.md) |
| [Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates) | Known-CVE, exposure and misconfiguration checks | Deferred: run Nuclei against a throwaway target |
| awesome-api-security | Curated API testing tools and articles | Reference for tool choice; nothing run |
| awesome-graphql-security | GraphQL-specific testing | Not applicable: the platform has no GraphQL |
| [Retire.js](https://retirejs.github.io/retire.js/) / `npm audit` | Vulnerable client-side and Node dependencies | Deferred: action-platform's own CI and security scanner cover dependencies |
| OWASP vulnerable labs (Juice Shop, crAPI, VAmPI) | Practice targets with known flaws | Deferred: useful to calibrate throwaway payload runs, never a target of the default scan |
