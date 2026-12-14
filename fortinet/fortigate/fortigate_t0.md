# AIA: FortiGate T0 guidance (IPS signatures, agent-tempo rate idea, block point)

Spec: `../../docs/SPEC.md` (FortiGate / PAN row: "IPS signatures for NemesIIS shapes;
rate-limit policy for agent tempo"). Authored 2026-12-12. **Not loaded on a FortiGate yet.** The CLI below is
**[ASSUMPTION]**-grade: custom-signature keywords (`--pcre`, `--context`, `--rate`, `--track`) and IPS-sensor options
(`rate-*`, `quarantine*`, `cve`) are from FortiOS 6.4–7.x usage and couldn't be checked against the current CLI
reference. Run `config ips custom` / `config ips sensor` with `?` on your version first.

## Precondition: inbound SSL inspection

Almost every target serves HTTPS. Without **inbound (server-protection) deep inspection** on the policy in front of the
web servers (an `ssl-ssh-profile` with the server's certificate), the IPS sees no URI or header and **none of the
signatures below can fire**. FortiGuard's own NemesIIS signatures have the same limit. If inbound inspection isn't
possible, these behaviours are left to the EDR and the SIEM rules.

## Custom IPS signatures

**Review 1 (2026-12-12):** a **single** signature hit never quarantines a source. A lone `WinSxS`,
`HttpContext.Current` or custom `X-C` header can come from a documentation search, an application or a proxy; only
**rate** signatures (the same shape repeated from one source) and repeated **command content** quarantine. The Audit
sensor carries **no** `quarantine` lines at all (it used to set `action pass` *and* `quarantine attacker`, so a match
could quarantine a source during Audit).

**"pass + log"** below means the GUI action **Monitor**: CLI `set action pass` with `set log enable` (allow and log). Confirm a test request produces an IPS log entry; a pass entry without logging records nothing.

| Signature | AIA | Matches | Sensor action: Audit | Contain-light / Full |
|---|---|---|---|---|
| `AIA.Exploit.NemesIIS.Shape` | 07 | NemesIIS request shapes in the URI (curly quote, line separator, VB tokens, WinSxS), **single request** | pass + log | **pass + log** (feeds FortiSIEM 07b; never a block on its own) |
| `AIA.Exploit.Tempo` | 07 | same shapes, **≥ 5 in 15 s from one source** (was 10 in 30 s; tuning) | pass + log | block + quarantine attacker 7 d, **only on the `AIA-QZ-Dest` policy** (verified single-class B/C/D destinations); everywhere else pass + log |
| `AIA.WebShell.HeaderCmd` | 05 | `X-C` / `X-Cmd` / `X-Command` / `X-Exec` header whose value **carries a command** (`cmd /c`, `powershell`, `whoami`, `certutil`, `net user`, `ipconfig`, `systeminfo`, `tasklist`, `reg save`), single request | pass + log | **pass + log** (FortiSIEM `AIA-05a-ips` Medium) |
| `AIA.WebShell.HeaderCmd.Rate` | 05 | the same command-carrying header **≥ 2 times in 60 s from one source** (a shell being used). Review 4: it must count **requests**, never log rows of other signatures: FortiSIEM matches the exact names, and in Audit send **one** request carrying two command headers (`X-C` and `X-Cmd`) from a test client and confirm `.Rate` does **not** fire; if it does, the rate counts header matches, so raise `--rate` to `3,60` and re-test with two separate requests **[ASSUMPTION: one IPS match per signature per request]** | pass + log | block + quarantine attacker 7 d, **only on the `AIA-QZ-Dest` policy**; everywhere else pass + log |
| `AIA.WebShell.ParamB64` | 05 (hunting) | base64-looking `p` / `cmd` parameter on a script page, ≥ 3 in 10 s | pass + log | **pass + log** (review 2: a long base64-looking value is not a command; the IPS cannot decode it, and encoded app state / tokens look the same. Never quarantines) |
| `AIA.Probe.404Rate` | 09 | ≥ 50 server 404s to one client in 300 s | pass+log (never block: crawlers) |
| `AIA.LLMProbe.URI` | 10 | `/v1/models`, `/api/tags`, … (ARTEX H1) | pass+log only |
| `AIA.AgentUA.NemesIIS` | 13 | `(NemesIIS)` in User-Agent | pass+log only (booster) |

```
config ips custom
    edit "AIA.Exploit.NemesIIS.Shape"
        set signature "F-SBID( --name \"AIA.Exploit.NemesIIS.Shape\"; --protocol tcp; --service HTTP; --flow from_client; --pcre \"/(%E2%80%9[CD]|%EF%BC%82|%E2%80%A8|WinSxS|Shared(%20|\\+)Sub|%23If(%20|\\+)P|HttpContext\\.Current|WScript\\.Shell)/i\"; --context uri; )"
    next
    edit "AIA.Exploit.Tempo"
        set signature "F-SBID( --name \"AIA.Exploit.Tempo\"; --protocol tcp; --service HTTP; --flow from_client; --pcre \"/(%E2%80%9[CD]|%EF%BC%82|WinSxS|Shared(%20|\\+)Sub|HttpContext\\.Current|\\.\\.(\\/|%2f|%5c)|%2e%2e)/i\"; --context uri; --rate 5,15; --track SRC_IP; )"
    next
    edit "AIA.WebShell.HeaderCmd"
        set signature "F-SBID( --name \"AIA.WebShell.HeaderCmd\"; --protocol tcp; --service HTTP; --flow from_client; --pcre \"/^X-(C|Cmd|Command|Exec)\\s*:[^\\r\\n]*(cmd(\\.exe)?\\s*\\/c|powershell|pwsh|whoami|certutil|net1?\\s+(user|group|localgroup)|ipconfig|systeminfo|tasklist|reg\\s+save)/mi\"; --context header; )"
    next
    edit "AIA.WebShell.HeaderCmd.Rate"
        set signature "F-SBID( --name \"AIA.WebShell.HeaderCmd.Rate\"; --protocol tcp; --service HTTP; --flow from_client; --pcre \"/^X-(C|Cmd|Command|Exec)\\s*:[^\\r\\n]*(cmd(\\.exe)?\\s*\\/c|powershell|pwsh|whoami|certutil|net1?\\s+(user|group|localgroup)|ipconfig|systeminfo|tasklist|reg\\s+save)/mi\"; --context header; --rate 2,60; --track SRC_IP; )"
    next
    edit "AIA.WebShell.ParamB64"
        set signature "F-SBID( --name \"AIA.WebShell.ParamB64\"; --protocol tcp; --service HTTP; --flow from_client; --pcre \"/\\.(aspx|ashx|asmx|php|jsp)\\?(.*&)?(p|cmd)=[A-Za-z0-9+\\/%]{16,}/i\"; --context uri; --rate 3,10; --track SRC_IP; )"
    next
    edit "AIA.Probe.404Rate"
        set signature "F-SBID( --name \"AIA.Probe.404Rate\"; --protocol tcp; --service HTTP; --flow from_server; --pattern \"HTTP/1.1 404\"; --context header; --rate 50,300; --track DST_IP; )"
    next
    edit "AIA.LLMProbe.URI"
        set signature "F-SBID( --name \"AIA.LLMProbe.URI\"; --protocol tcp; --service HTTP; --flow from_client; --pcre \"/^\\/(v1\\/(models|chat\\/completions|completions|messages)|api\\/(chat|generate|tags)|ollama\\/|\\.well-known\\/ai-plugin\\.json)/i\"; --context uri; )"
    next
    edit "AIA.AgentUA.NemesIIS"
        set signature "F-SBID( --name \"AIA.AgentUA.NemesIIS\"; --protocol tcp; --service HTTP; --flow from_client; --pattern \"(NemesIIS)\"; --context header; --no_case; )"
    next
end
```

## IPS sensor (inbound web)

**Audit** (ship this first; nothing is blocked or quarantined):

```
config ips sensor
    edit "AIA-Inbound-Web"
        set extended-log enable
        config entries
            edit 1
                set rule <ids of AIA.Exploit.Tempo, AIA.WebShell.HeaderCmd.Rate>
                set status enable
                set action pass
                set log enable
                set log-packet enable
            next
            edit 2
                set cve "CVE-2026-142748"            # FortiGuard's own signatures for the CVE (NemesIIS FortiSIEM hunt 7)
                set status enable
                set action pass
                set log enable
            next
            edit 3
                set rule <ids of AIA.Exploit.NemesIIS.Shape, AIA.WebShell.HeaderCmd, AIA.WebShell.ParamB64, AIA.Probe.404Rate, AIA.LLMProbe.URI, AIA.AgentUA.NemesIIS>
                set status enable
                set action pass                      # log only in every mode (single hits, base64 hunting, Low, booster)
            next
        end
    next
end
```

**Contain-light / Full** (the promotion changes entries 1 and 2 only; entry 3 stays log-only). **Review 3:** this
promoted form is the sensor of **one** policy only: the WAN → server policy whose destination is the address group
`AIA-QZ-Dest` (below). Every other inbound web policy keeps the Audit form (`AIA-Inbound-Web-LogOnly`).

```
config ips sensor
    edit "AIA-Inbound-Web"
        config entries
            edit 1                                   # rate signatures only: repeated shapes / commands from one source
                set action block
                set quarantine attacker
                set quarantine-expiry 7d0h0m         # SPEC: auto blocks expire after 7 days (enforced by the FortiGate)
                set quarantine-log enable
            next
            edit 2                                   # vendor CVE signatures: drop the exploit request itself,
                set action block                     # no source quarantine on a single hit (FortiSIEM AIA-07b
            next                                     # counts repeats)
        end
    next
end
```

- **Quarantine only in front of verified, exclusive, non-A destinations (review 3).** A rate signature quarantines
  the *source*, so the destination's class decides whether that automated action is allowed - and a host in two
  classes (C+D, B+E, …) gets **no** automated action at all. The FortiSIEM policy exclusions do not govern the IPS, so
  the sensor placement does:
  - **`AIA-QZ-Dest`** (FortiGate address group, the destination of the one quarantining policy) holds only servers
    with a **positive, single** class B, C or D membership, checked against the CMDB / inventory when the address is
    added. Class A, untagged, ambiguously classified and **conflicted** destinations are never in it: they sit behind
    `AIA-Inbound-Web-LogOnly` (entry 1 `action pass`, no quarantine; class A may use the request-drop form below).
    **Role hosting (design decision 2026-12-13):** a shared / student web hosting server (CMDB `AIA-Hosting`, inventory Role
    `hosting`) is **never** in `AIA-QZ-Dest`, whatever its class: it sits behind `AIA-Inbound-Web-LogOnly` (log only, no
    quarantine, no request drop - no automated network action of any kind). The daily conflict report also lists any
    `AIA-QZ-Dest` member that is in `AIA-Hosting` (a stop, like a conflict).
    **Quarantine sources (review 4):** the address the sensor would quarantine is the SOURCE; a hosting server's own
    address (any alias: `AIA-Hosting-Addresses`, generated from the inventory alias closure) must never be quarantined, so
    it is on the sensor's exempt list together with `AIA-Allowlist` and `AIA-Non-Public`. Without a maintained
    `AIA-Hosting-Addresses` (marker `192.0.0.170/32` present) entry 1 of the quarantining policy stays `action pass`.
  - **Change procedure (the check at action time):** the group is the classification the FortiGate acts on, so a
    server is removed from `AIA-QZ-Dest` **before** its class changes and re-added only after the new single class
    is verified, **and every quarantine already created for traffic to it is revalidated** (review 5: removing
    the server stops new quarantines only; a 7-day quarantine made while it was class C stays after it becomes C+D).
    Run `AIA-Active-Blocks` / the revalidation in `../fortisiem/aia_response_fortisiem.md` § 7 (review 6: the CURRENT quarantine
    inventory read from the FortiGate, intersected with the IPS logs): each active quarantine keeps its
    targets (from the IPS logs), and one whose target is no longer a verified single-class B/C/D `AIA-QZ-Dest` member
    is cleared (Quarantine Monitor → delete, or `POST /api/v2/monitor/user/banned/clear_users`). The daily `AIA class conflicts` report (`../fortisiem/aia_response_fortisiem.md` § 5) also lists any
    `AIA-QZ-Dest` member that is in `AIA-Class-Conflict`, untagged or class A; a non-empty list is a stop: set entry
    1 of the quarantining policy back to `action pass` until it is fixed.
  - **Promotion test (DEPLOY checklist):** a test server listed in two classes (C and D) behind the production
    policies; a rate-signature replay against it from a test client must log, and the Quarantine Monitor must stay
    empty. Repeat against a class A test VIP.
- **Class A: never quarantined by the IPS (review 2).** The IPS quarantine always expires, and a class A block
  must stay until a person releases it. So:
  - **Class A destinations:** put class A servers behind their **own** WAN → server policy with the sensor
    `AIA-Inbound-Web-ClassA`: the same entries, but entry 1 is `set action block` with **no** `quarantine` lines
    (the shaped / command request is dropped; the source is not quarantined). The source block for class A is the
    human-release block: the FortiSIEM `[R]` address-group block (no expiry; `../fortisiem/aia_response_fortisiem.md` § 2), or
    the analyst blocks by hand from the incident.
  - **Class A sources:** every class A address is in `AIA-Internal-Nets` and therefore in the sensor's exempt list
    (below): a class A host is never quarantined, whatever it sends.
  - Where the policy split cannot be built (class A behind the same VIP as other servers), leave entry 1 on
    `action block` **without** quarantine for that policy.

**Prerequisites before any quarantine is enabled (review 2).** Promote entry 1 to `quarantine attacker` only
when all of these are verified and written down; otherwise keep it `action pass` (or `block` without quarantine):
1. **Exemptions verified:** `AIA-Allowlist`, `AIA-Internal-Nets` and `AIA-Non-Public` (review 3: every
   special-purpose range, so a multicast, reserved, documentation or CGNAT source is never quarantined) are in the
   sensor's exempt list (or an allow
   policy without IPS sits above), and a test from an allowlisted address that triggers `AIA.Exploit.Tempo` (e.g. a
   lab replay against a test VIP) shows **no** quarantine entry.
2. **Attacker-source visibility:** the FortiGate sees the real remote client on that policy. If a CDN, load
   balancer, reverse proxy or upstream NAT sits in front of it, the IPS source is the proxy and quarantine would block
   every user behind it: **quarantine stays disabled** for that policy.
3. **Class A routed** as above (own policy and sensor without quarantine), and **conflicted / untagged / ambiguous
   destinations** behind the log-only sensor; the quarantining policy's destination is `AIA-QZ-Dest` only, and the
   C+D conflict test above passed.
4. **Expiry tested:** a test quarantine with `quarantine-expiry 0d0h10m` on a documentation address disappears on its
   own; then set `7d0h0m`.
- **Never quarantine your own ranges:** add `AIA-Internal-Nets` (RFC 1918, CGNAT, your public ranges and server
  addresses) to the exempt list with `AIA-Allowlist`; the sensor sits on the WAN → servers policy only, so the
  quarantined address is always the remote client of the request (the attacker's source).
- **Allowlist:** add an IPS **exempt** entry (`config exempt-ip` under the sensor entry) for `AIA-Allowlist`
  addresses, or place an allow policy without IPS above the protected policy for them.
- **Release:** **Dashboard → Quarantine Monitor** (or `diagnose user quarantine delete src4 <ip>`), or wait for the
  expiry. **[ASSUMPTION]** about the 7.x CLI form. A release by a person can only be undone by live traffic (the IPS
  quarantines on a live signature hit, i.e. on evidence newer than the release); the FortiSIEM `[block]` copies exclude
  released addresses (`AIA-Released`, review 5).
- **Audit transition (review 5):** switching the sensor back to `action pass` stops new quarantines but leaves the
  existing ones for up to 7 days. Entering Audit therefore also clears every AIA quarantine entry (the
  `AIA-Active-Blocks` export first, then delete each listed address; `../fortisiem/aia_response_fortisiem.md` § 7) and re-checks that
  the Quarantine Monitor lists no AIA entry (review 6: the empty check reads the current inventory, `GET
  /api/v2/monitor/user/banned`, not the 7 days of IPS logs, which remain after a clear). Tested before every promotion (DEPLOY Phase 2).
- The FortiSIEM rules `AIA-05a-ips` and `AIA-07b` read these signatures' logs (`attackName` = the signature name).
- **Matching limits (review 1):** the `--pcre` patterns carry `/i` (case-insensitive); the IPS normalises
  percent-encoding in the URI before matching for most HTTP signatures **[ASSUMPTION]** (check your version's
  `--context uri` behaviour against `%57inSxS`). Header values are not URL-decoded.

## Agent tempo ("≥ 5 shaped requests with median gap ≤ 3 s", tuned 2026-12-12): what's possible

| Mechanism | Can it express it? |
|---|---|
| **Median** gap | **No.** No FortiGate feature computes a per-source median inter-request gap |
| IPS signature **rate** (`--rate N,S` + `--track SRC_IP`, or the sensor's `rate-count` / `rate-duration` / `rate-track src-ip`) | **Approximately.** "N matching requests in S seconds from one source" is a **mean**-rate test. 5 in 15 s ≈ mean gap ≤ 3 s. It only counts requests that match the signature, which is what makes it usable: rate-limit **exploit-shaped** and **web-shell-shaped** requests, not all traffic |
| A rate on **all** HTTP requests | Technically possible (a signature matching any request), but **don't**: a browser fetches 30+ assets in a second and would be blocked |
| **DoS policy** (anomaly sensors) | **No.** DoS anomalies are L3/L4 (SYN flood, session counts per source). Agents reuse one keep-alive connection for many requests, so `tcp_src_session` / `tcp_syn_flood` never see the tempo |
| Per-URL request-rate limits | Not on FortiGate. Available on **FortiWeb / FortiADC** (HTTP request-rate limiting per URL and source), if the district has one in front of IIS |

Conclusion: at T0, use the rate-based **custom signatures** (`AIA.Exploit.Tempo`, `AIA.WebShell.HeaderCmd.Rate`;
`AIA.WebShell.ParamB64` is log-only since review 2). The true
"median ≤ 3 s" test runs in the SIEM (LogScale AIA-07, `../../crowdstrike/aia_logscale.md`) or in the offline analyzer. The
".NET build enumeration" arm of AIA-07 (≥ 3 distinct `_4.0.<build>_` paths in 5 min) needs distinct-value counting,
so it lives in FortiSIEM `AIA-07c`, not in a signature.

## Palo Alto equivalent (where PAN is the edge)

Custom **vulnerability** signatures (Objects → Custom Objects → Vulnerability) with the same URI / header patterns
(`http-req-uri-path`, `http-req-headers` contexts). PAN signatures support a **time attribute** (interval + threshold,
tracked by source), which is the same mean-rate approximation. Use the block-ip action with a duration of 604800 s
(7 days), never on class A destinations or sources (human-release block instead), never on a rule whose
destinations include a conflicted, untagged or class A server (review 3: same `AIA-QZ-Dest` split), and never on
the base64-parameter signature. **[ASSUMPTION]**: not checked against current PAN-OS documentation.
