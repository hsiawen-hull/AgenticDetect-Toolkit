# AIA: FortiSIEM response: CMDB classes, Notification Policies, FortiGate block remediation

Spec: `../../docs/SPEC.md` (response matrix, rollout modes, safety rules). Authored
2026-12-12. **Not configured in a FortiSIEM yet.** **[ASSUMPTION]** marks menu labels and behaviour that couldn't be
checked against Fortinet documentation.

## 1. CMDB device groups (asset class)

**CMDB → Devices → (group tree) → New group**, in a folder named `AIA Asset Classes`:

| Group | SPEC class | Members |
|---|---|---|
| `AIA-Class-A` | identity/core: DC, AD FS, CA, Entra Connect, security consoles | named devices |
| `AIA-Class-B` | critical single-instance: SIS / self-service, ERP, payment, single-box main site | named devices. **Untagged servers count as B** (see 3) |
| `AIA-Class-C` | redundant / low-impact internet-facing | pool nodes, departmental, test |
| `AIA-Class-D` | internal non-critical server | |
| `AIA-Class-E` | endpoints | workstation groups |
| `AIA-Servers` | union of A–D (used by AIA-11o / 11n / 12) | nested groups: **positive A–D membership only**, never "everything not in E" |
| `AIA-Class-Conflict` | conflicting memberships (review 2) | devices in more than one class group, moved here from the daily conflict report; excluded from every action policy |
| `AIA-Hosting` | **Role hosting** (design decision 2026-12-13): shared / student web hosting servers, alert only | devices whose inventory Role contains `hosting`. Not a class: the device **also** stays in its one class group (notification routing and severity unchanged). **Excluded from every action policy** (`AIA-NP-*-Block`: `[R]` / `[D]`), from the optional FortiEDR isolate remediation (`../fortiedr/README.md` § 5) and from `AIA-QZ-Dest` (`../fortigate/fortigate_t0.md`) |
| `AIA-Class-All`, `AIA-Class-Not-A` … `AIA-Class-Not-D` | rule-side class resolution (review 7) | nested groups only: `All` = A-E + `AIA-Class-Conflict`; `Not-X` = the four other class groups + `AIA-Class-Conflict`. Used by `<ONECLASS>` (`aia_rules_fortisiem.md` Conventions): a `[block]` copy matches only when the target's host name and every destination address, combined, are exactly one class A-D (or both untagged = B) |

**Membership is mutually exclusive; any conflict fails closed (reviews 1 and 2).** A device belongs to exactly
one `AIA-Class-*` group. A device in **two or more** class groups, **in any combination** (A+C, B+E, C+D, C+E, …),
gets **no automated response at all**, only a notification:
- **Every policy that carries an action** (`[R]` / `[D]`, or the EDR containment trigger) names **one** class group in
  Affected Items **and excludes the other four** (`AIA-Class-C` excluding `AIA-Class-A`, `-B`, `-D`, `-E`, and so on
  for every class, E included) **[ASSUMPTION: exclude support in Affected Items]**. A C+D device therefore matches
  neither the C nor the D action policy.
- `AIA-Class-Conflict` (CMDB group, top of the `AIA Asset Classes` folder): the daily report `AIA class conflicts`
  (devices in more than one `AIA-Class-*` group) lists them; the CMDB owner moves each into `AIA-Class-Conflict`
  until it is resolved, and **every** action policy also excludes `AIA-Class-Conflict`. The notification-only policy
  `AIA-NP-Conflict` (§ 3) pages / emails for those devices.
- **Exclusivity is checked when the action runs, or there is no action (review 3).** FortiSIEM evaluates a
  policy's Affected Items (with its exclusions) when the incident is created, i.e. at the moment the remediation
  runs, so a device that became C+D an hour ago already matches no action policy. **If your version has no exclude
  list, no policy carries `[R]` / `[D]` or a containment trigger in any mode: notification only.** (The round-2
  fallback - act while yesterday's conflict report was empty - is withdrawn: a conflict introduced after the report
  received automated action until the next review.) The daily conflict report stays as inventory hygiene, not as the
  safety check. Groups that are disjoint only by convention are not fail-closed. The
EDR's isolation automation must read the same, disjoint classes: an A or B device is never auto-isolated, whatever
FortiSIEM says. **Untagged = B for response**, but an untagged device is **not** in `AIA-Servers` (AIA-11o needs a
positive A–D class).

**Resources** (not CMDB devices):

| Group | Where | Contents |
|---|---|---|
| `AIA-Allowlist` | Resources → Networks (or IP watch list) **[ASSUMPTION about the best object type on your version]** | partner ranges, your vulnerability scanners, your security provider's scanning egress. Every IIS/firewall rule excludes it (`<NOT_ALLOW>`) **and** the FortiGate block skips it (section 4) |
| `AIA-Agentic-Infrastructure` | Resources → Malware IPs | published feeds (ARTEX threat feed, NemesIIS public block list). AIA-11 |
| `AIA-Proxies` | Resources → Networks (review 2) | your reverse proxies, load balancers, CDN / WAF egress, NAT addresses: **never a block target**; excluded by `<BLOCKABLE>` (`aia_rules_fortisiem.md`, Conventions) |
| `AIA-Proxied-Sites` | CMDB group (review 2) | IIS hosts whose logged `c-ip` is a proxy (no verified X-Forwarded-For in `srcIpAddr`): their incidents notify but never feed `[R]` |
| `AIA-Non-Public` | Resources → Networks (review 3) | every IANA special-purpose range (loopback, link-local, multicast, reserved, documentation, CGNAT, private, benchmarking, IPv6 ULA / link-local / multicast / documentation / IPv4-mapped; full list in `aia_rules_fortisiem.md`, Conventions, `<PUBLIC>`). A `[block]` copy requires `srcIpAddr` (11o: `destIpAddr`) **outside** it, and the FortiGate quarantine sensor exempts it |
| `AIA-Released` | Resources → Networks (or IP watch list) (review 5) | addresses a person released from an automated block (any class). Every `[block]` copy excludes it, so old or replayed evidence never re-blocks a released address; it stays notify-only until a person removes it after reviewing newer evidence (§ 7) |
| `AIA-Internal-Nets` | Resources → Networks | RFC 1918, CGNAT (100.64/10), your public ranges, every `AIA-Servers` address. **Never blocked**: it sits in the FortiGate allow policy above the block deny with `AIA-Allowlist`, so a remediation that names an internal or server address (a mis-attributed `srcIpAddr`) has no effect: the block fails closed |

## 2. Remediation setup (FortiGate block IP)

**Default: FortiSIEM automatic blocking is DISABLED (review 1).** The built-in remediation writes to a FortiGate
address group, which has **no expiry**, and the SPEC requires that automatic blocks expire after 7 days through a
mechanism, not a review. So, as shipped:
- **Class A:** the `[R]` / `[D]` action may be enabled in Contain-light / Full. Class A blocks have no expiry by
  design (human release): they go **only** to the address group **`AIA-Block-Hold`**, referenced by a deny policy
  (inbound for `[R]`, outbound for `[D]`) and released by a person with the Unblock script (§ 6). **Never** the
  FortiGate IPS quarantine or the banned-IP / quarantine list (User & Authentication → Quarantine): those expire and
  are an automated-release API (review 3, design decision: class A uses a separate human-release mechanism).
- **Classes B–D:** `[R]` / `[D]` stay **off** in every mode until the district **verifies an expiring mechanism** on
  its version (test below). Until then the automatic, expiring edge block for B–D is the **FortiGate IPS quarantine**
  (`../fortigate/fortigate_t0.md`, native `quarantine-expiry 7d`), and FortiSIEM notifies; the analyst blocks by hand from the
  incident if needed.
- **Verifying an expiring mechanism:** if your remediation script writes to the FortiGate **banned-IP / quarantine
  list** (User & Authentication → Quarantine) with an expiry parameter, run it against a documentation-range IP
  (`192.0.2.10`) from a test incident with expiry 600 s and confirm the entry disappears on its own. Only then enable
  `[R]` for B–D with expiry 7 d. **[ASSUMPTION]** that your version's script exposes the expiry.
- **Expiry counts from the evidence, not from the run (review 3).** The block must end 7 days after the newest
  event that supports it (the incident's last event, `lastSeenTime` **[ASSUMPTION]**), not 7 days after the incident
  was created: a late-ingested or re-imported old log must not get a fresh 7 days. Add to the verification: replay a
  test event whose timestamp is 6 days old; the block must expire within about a day, and an 8-day-old event must
  block nothing. If the script cannot take the expiry from the event time, B–D `[R]` / `[D]` stay off. (The FortiGate
  IPS quarantine starts at the live signature hit, so it already counts from the event.)

Built-in path, as documented in Fortinet's KB "How to configure remediation toward FortiGate":

1. On the FortiGate: create a REST API admin and token with write access to firewall addresses and address groups only
   (least privilege).
2. FortiSIEM **ADMIN → Setup → Credentials → Step 1 → New**: Device Type *Fortinet FortiOS*, Access Protocol
   **HTTPS** (not `FORTIOS_REST_API`, which the KB says doesn't work with remediation scripts), port 443, URI
   `https://<fortigate>/api/v2/authentication`, password = the API token.
3. **Step 2**: associate the credential with the FortiGate's IP and **Test**.
4. The script used everywhere below: **`Fortinet FortiOS - Block Source IP FortiOS 7.x via FortiOS API`**. It blocks
   the incident's **`srcIpAddr`**, run on Super/Collector, **without validating it**, so the validation happens before
   the incident exists (review 2): `[R]` is attached **only** to the `… [block]` rule copies, whose filters carry
   `<BLOCKABLE>` and group by `srcIpAddr` alone (`aia_rules_fortisiem.md`, Conventions). That guarantees exactly one
   candidate per incident that is the **remote client of a web/edge request**, public, not internal or one of your
   servers (`AIA-Internal-Nets`), not a proxy / load balancer / NAT (`AIA-Proxies`), not from a site whose `c-ip` is a
   proxy (`AIA-Proxied-Sites`) and not allowlisted (`AIA-Allowlist`). An incident that fails any of these only
   notifies; an ambiguous one (several sources, a process-only rule, an internal source) never has a `[block]` copy.
   The FortiGate allow-above-deny policy (step 5) stays as the backstop, not as the check. Unblock uses the matching built-in **Unblock** script
   **[ASSUMPTION about its exact name: pick the FortiOS "Unblock Source IP" entry in the list]**.
5. On the FortiGate, make sure the block **group** is used by a **deny policy at the top of the inbound
   (WAN → servers) policy list**, with an **allow policy above it for `AIA-Allowlist`**. The second policy means an
   allowlisted address added by mistake still gets through. **[ASSUMPTION]** that the script writes to an address group
   rather than the banned-IP (quarantine) list. Check what your script version does: run it once against a
   documentation-range IP (e.g. `192.0.2.10`) from a test incident, then look at the FortiGate.

### Block destination (`[D]`, AIA-11o only)

AIA-11o's attacker is the **destination**. Use the built-in **"Block Destination IP"** FortiOS script if your version
lists one **[ASSUMPTION]**; otherwise block it by hand from the incident (add `destIpAddr` to the block group, which
the outbound deny policy (servers → WAN) must also reference). **Review 3:** `[D]` is attached only to the
`AIA-11o [block]` copy (`destIpAddr` passes `<PUBLIC>` and is not internal, a proxy or allowlisted; one destination
per incident) through the same class-exclusive policies as `[R]`: class A server → `AIA-Block-Hold` (human release),
B–D → only a verified expiring mechanism (expiry from the event), conflict → notification only.

### Expiry (SPEC: 7 days, class A none): not native in FortiSIEM

- An **address-group** entry has no expiry. FortiSIEM has no built-in "unblock after N days" action. That is why
  B–D automatic blocking ships disabled (above).
- Expiring mechanisms:
  1. **FortiGate IPS quarantine** (`../fortigate/fortigate_t0.md`): the sensor's *quarantine attacker* action has a native expiry
     (`quarantine-expiry`), so the T0 blocks expire after 7 days on their own. This is the B–D automatic block.
  2. A remediation script that writes to the **banned-IP / quarantine list** with an expiry (verify as above).
- A **weekly release review** (scheduled report "AIA incidents with remediation older than 7 days", then **Actions →
  Remediate Incident → Unblock**) remains useful hygiene for hand-made blocks, but it is **not** an expiry and does
  not justify enabling `[R]` for B–D.
- A block-with-expiry function inside FortiSIEM would be a custom script, which this pack doesn't ship (SPEC:
  native first).

## 3. Notification Policies (class × confidence)

**ADMIN → Settings → General → Notification Policy → New** **[ASSUMPTION about the menu path; 6.x: ADMIN → Settings →
Notification Policy]**. Each policy: **Severity**, **Rules** (pick by name, all `AIA-…`), **Affected Items** (CMDB
group), **Action**. Only built-in actions are used: **Send Email/SMS**, **Run Remediation/Script** (FortiGate block),
**Send SNMP Trap** (if your NOC uses it), and **syslog forwarding** where your version offers it. **Not used:**
*Send XML file over HTTP(S)*, Kafka, and integration policies (SPEC: no custom webhooks).

Rule sets (review 2: split by **confidence and evidence class**, so routing and response can tell endpoint
evidence from web-only evidence; `aia_rules_fortisiem.md`, Conventions):
- **AIA-High-Endpoint** = **AIA-SEQ** (≥ 3 distinct steps on one host in a sliding 60 min, at least one endpoint step)
  and **AIA-03a** (KEY PROVEN: the `aspnet_regiis.exe` image under the worker with a decrypt / export switch; review
  11) - **2026-12-13, SPEC "High = sequence"**. These are the only FortiSIEM incidents an EDR containment decision may key on.
- **AIA-High-Page** (review 11, design decision 2026-12-13) = **AIA-03e** (KEY EXPRESSION: a PowerShell key
  expression on a command line). High severity: it is selected by the same `AIA-NP-*-High` notification policies (page /
  SOC email), but it is **never** in AIA-High-Endpoint, never `[R]`, and never feeds an EDR containment decision: a
  command-line regex cannot prove the expression ran (a quoted string inside a mixed statement meets it). It counts as the
  KEY step of AIA-SEQ. Every endpoint rule needs verified worker ancestry
  (`<LINEAGE>` / ProcessGuid join), never the app-pool identity alone (review 3), and since 2026-12-13 never a
  bare `java` / `javaw` parent (`<JAVAAPP>`).
- **AIA-Step** (2026-12-13) = the Medium step signals AIA-01/01g, AIA-02k/02v/02r/02d/02x/02p/02i (02k = the KEY search, review 10), AIA-04a/04b/04b2/04c,
  AIA-06: notify (class A: page), **never** `[R]`, never a containment trigger. They used to be AIA-High-Endpoint
  (AIA-01/02/04/06 High): one marker command or one page write no longer contains a host. The web step rules
  `AIA-SEQ-w*` (severity 1) feed AIA-SEQ only and have no policy.
- **2026-12-13 (SPEC "Host kill chain + per-host windows"):** `AIA-SEQ-fp High` (a host on the 24-h
  `AIA-Fingerprinted` watch list + 2 distinct post-exploit steps, ≥ 1 endpoint step) joins **AIA-High-Endpoint**; the
  tumbling-deployment copies `AIA-SEQ-late Medium` are an **ALERT-ONLY APPROXIMATION** (AIA-Medium, never a containment
  trigger). The NETRECON rules **AIA-14c/14s/14p/14l/14f/14a** join **AIA-Step** (notify, class A page; **never** `[R]` /
  `[D]` - the source is our own server). The FINGERPRINT incidents keep their own routing and `[block]` logic unchanged
  and never act on the host; since 2026-12-13 (targeted probing only) only **exploit-shaped** probing feeds the watch
  list: AIA-08, AIA-08w answered 500 and the feeder `AIA-SEQ-fx` (severity 2, **no** policy, no `[R]`). AIA-07 / 09 / 10
  incidents no longer feed it.
- **AIA-High-Web** = AIA-03c (corroborated, = AIA-03w), AIA-05 (corroborated), AIA-05a-ips2.
- **AIA-Medium** = 03c1, 05a1, 05a-ips, 05e1, 05f1 (single command/secret requests), AIA-06s (EDR-killer / unsigned driver with no anchor; Medium since review 3), AIA-07a/b/c/d (and the notify-only 07c-s / 07d-s where no `aspnetBuild` attribute exists), 08, **08w**, 09, **11o** (server → listed infrastructure), 12.
- **AIA-Low** = AIA-10, AIA-11 (inbound), AIA-11n (non-server host → listed). **Score** = AIA-SCORE-*. Boosters (AIA-13,
  AIA-T) and the hunting reports (AIA-05b, 05c, 05x, AIA-LIN, AIA-03b Hunt, AIA-04j Hunt) have **no** policy.
- **AIA-Block** = the `… [block]` copies (`<BLOCKABLE>` incl. `<PUBLIC>`, grouped by `srcIpAddr, hostName`) of
  03c/03c1, 05 (High), 05a1, 05a-ips/05a-ips2, 05e1, 05f1, 07a/b/c/d, 08w. The only rules that ever carry `[R]`.
  **Inbound AIA-11 (Low) is not in it** (review 3: a single listed-IP hit could invoke `[R]`, although Low =
  notify / digest).
- **AIA-Block-Dest** = `AIA-11o [block]` (review 3). The only rule that ever carries `[D]`.
- **Per-rule actions (review 4: one row per rule, so a change to one rule's action is visible on its own row).**
  Every row: Contain-light and Full only (Audit: none), High / Medium only, `block_ok` = the `[block]` copy's
  `<BLOCKABLE>` filter, class conflict / class E = no action.

  | Rule copy | FortiSIEM action | Class A | Classes B–D | FortiGate IPS (T0) |
  |---|---|---|---|---|
  | `AIA-03c [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — |
  | `AIA-03c1 [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — |
  | `AIA-05 [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — |
  | `AIA-05a1 [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — (built only on the parsed `httpCmdHeader` attribute; without it there is no 05a1 incident and no block, only the `AIA-05a-raw Hunt` report: review 6) |
  | `AIA-05a-ips [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — |
  | `AIA-05a-ips2 [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | `AIA.WebShell.HeaderCmd.Rate` rate signature: quarantine 7 d, `AIA-QZ-Dest` policy only (verified single-class B/C/D) |
  | `AIA-05e1 [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — |
  | `AIA-05f1 [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — |
  | `AIA-07a [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | `AIA.Exploit.Tempo` rate signature: quarantine 7 d, `AIA-QZ-Dest` policy only (verified single-class B/C/D) |
  | `AIA-07b [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | `AIA.Exploit.Tempo` rate signature: quarantine 7 d, `AIA-QZ-Dest` policy only (verified single-class B/C/D) |
  | `AIA-07c [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — (built only on `aspnetBuild`; without it the `-s` form is notify-only, review 5) |
  | `AIA-07d [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — (built only on `aspnetBuild`; without it the `-s` form is notify-only, review 5) |
  | `AIA-08w [block]` | `[R] Block Source IP` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — |
  | `AIA-11o [block]` | `[D] Block destination` | `AIA-Block-Hold` (human release) | expiring, shipped disabled until verified | — |

`[R]` = remediation action **Block Source IP**, enforced on the FortiGate, **disabled by default for B–D** (§ 2), and
attached only to policies that select **AIA-Block** rules: their incident `srcIpAddr` is a validated remote client of
the request (the attacker's source; § 2 step 4). Never on process-only rules (step signals, AIA-SEQ, AIA-03a, AIA-03e), never on AIA-06, never on AIA-09 (an
approximation on FortiSIEM: notify only), AIA-11n, AIA-12 or AIA-11o, whose `srcIpAddr` is your own host: **AIA-11o
uses `[D]`** (AIA-Block-Dest only) = the same remediation pointed at `destIpAddr` (block destination, section 2; same
default, and the destination must pass `<PUBLIC>` and be listed, not internal, not a proxy and not allowlisted).
AIA-11 inbound and AIA-11n never block. **Web-only incidents (AIA-High-Web, the web Medium
rules) never trigger host isolation or a process kill** in any EDR automation: they block (where enabled) and
notify (SPEC "Cross-platform rules"). Only **AIA-High-Endpoint** (since 2026-12-13: **AIA-SEQ and AIA-03a only**; review 11: AIA-03a = KEY PROVEN, AIA-03e (KEY EXPRESSION) is `AIA-High-Page`, never) may
feed an EDR containment decision, and the EDR applies its own class rules. The step signals (`AIA-Step`) never do:
Medium = notify / page, the validated single-attacker-IP block of the web `[block]` copies, and the EDR's T0 inline
prevention (AV, ASR, Falcon IOA block-write / kill of dropped tools) - never isolation.

Extra recipients: **AIA-08w** (vulnerable code reached) also emails the server's **patch owner**; **AIA-03c / 03w**
incidents carry the instruction "verify whether key material was returned; rotate machineKey and every connection-string
credential if confirmed or unresolved" in the email body; **AIA-03a** (KEY PROVEN) incidents carry "key compromise: rotate
machineKey and every connection-string credential" (review 12).

Every action policy names **exactly one class** in Affected Items and excludes the other four class groups **and**
`AIA-Class-Conflict` (§ 1). "Excl. others" below means exactly that. **Since 2026-12-13 (design decision: Role hosting =
alert only) every `AIA-NP-*-Block` policy also excludes `AIA-Hosting`**: an incident on a shared / student web hosting
server reaches its class's notification policies (email / page, unchanged severity) and **no** `[R]` / `[D]` or containment
trigger, in every mode and class. **Outbound (review 2026-12-13):** the `AIA-11o [block]` incident's host is the
**source** server, so `[D]` (block the listed remote address) is never run for a hosting source - blocking the remote cuts
that server's own traffic. Keep every alias of a hosting server (each name and address the CMDB knows, old names
included) in `AIA-Hosting`, so the exclusion holds whichever alias an incident carries.
**Block address (review 4):** the policy exclusion covers the incident's affected host only, so every `[block]`
copy also refuses a block **address** (`srcIpAddr`; `[D]`: `destIpAddr`) in `AIA-Hosting-Addresses` - every address of
every inventory alias of a hosting server, generated from the inventory alias closure (`aia_rules_fortisiem.md`,
Conventions). A hosting server's public address seen as the remote party of an incident on ANOTHER host is never blocked.
**No resolution, no block:** if `AIA-Hosting-Addresses` is not maintained from the generated list (or its marker
`192.0.0.170/32` is missing), the `AIA-NP-*-Block` policies carry no `[R]` / `[D]` in any mode (notification only). Without exclude support, the action columns
below are empty in every mode (§ 1, review 3).

| Policy | Rules | Affected items | Audit | Contain-light / Full |
|---|---|---|---|---|
| `AIA-NP-A-High` | AIA-High-Endpoint, AIA-High-Page (review 11: AIA-03e, page only), AIA-High-Web | `AIA-Class-A`, excl. others | email **paging** address | email page; `[R]` (**no expiry**, human release; may be enabled) via `AIA-NP-A-Block` |
| `AIA-NP-A-Medium` | AIA-Medium, AIA-Step | `AIA-Class-A`, excl. others | email **page** (class A Medium pages: test it before promotion) | email page; `[R]` via `AIA-NP-A-Block` (may be enabled) |
| `AIA-NP-A-Block` | AIA-Block, AIA-Block-Dest | `AIA-Class-A`, excl. others | none (no action in Audit) | `[R]` / `[D]` into `AIA-Block-Hold` only, no expiry (human release). Never the IPS quarantine or banned-IP list (`../fortigate/fortigate_t0.md`) |
| `AIA-NP-A-Low` | AIA-Low | `AIA-Class-A`, excl. others | email SOC ("notify, watch") | same |
| `AIA-NP-B-High` | AIA-High-Endpoint, AIA-High-Page (review 11: AIA-03e, page only), AIA-High-Web | `AIA-Class-B` **and untagged** (see below), excl. others | email SOC | email SOC |
| `AIA-NP-B-Medium` | AIA-Medium, AIA-Step | same | email SOC | same |
| `AIA-NP-B-Block` | AIA-Block, AIA-Block-Dest | `AIA-Class-B`, excl. others (untagged only where the exclude list covers "all devices excluding A, C, D, E, Conflict") | none | `[R]` / `[D]` (7 d from the newest event) **only once an expiring mechanism is verified** (§ 2) |
| `AIA-NP-CD-High` | AIA-High-Endpoint, AIA-High-Page (review 11: AIA-03e, page only), AIA-High-Web | `AIA-Class-C` / `AIA-Class-D` (one policy each), excl. others | email SOC | email SOC. Isolation happens in the EDR (Falcon Fusion / Defender / FortiEDR playbook) on **EDR evidence**, **not FortiSIEM**, only for AIA-SEQ / AIA-03a (2026-12-13; AIA-03a = KEY PROVEN since review 11), never on AIA-High-Page (AIA-03e, KEY EXPRESSION), AIA-High-Web or a step signal, and never on a conflicting device. FortiEDR: a FortiSIEM AIA-SEQ reaches Collector isolation through the analyst, or an optional remediation that is off by default and gated on one CMDB class C/D/E (`../fortiedr/README.md` § 5) |
| `AIA-NP-CD-Medium` | AIA-Medium, AIA-Step | C / D, excl. others | email SOC | same |
| `AIA-NP-CD-Block` | AIA-Block, AIA-Block-Dest | C / D, excl. others | none | `[R]` / `[D]` (7 d from the newest event) only once verified (§ 2) |
| `AIA-NP-E-High` | AIA-High-Endpoint, AIA-High-Page (review 11: AIA-03e, page only), AIA-High-Web | `AIA-Class-E`, excl. others (review 2: the E policy used to have no exclusions, so a B+E device reached the E isolation path) | email SOC | email SOC (isolation in the EDR, Full mode, endpoint evidence only). **No IP block** (SPEC row E) |
| `AIA-NP-E-Medium` | AIA-Medium, AIA-Step | E, excl. others | email SOC | same |
| `AIA-NP-Conflict` | all AIA rule sets | `AIA-Class-Conflict` | email **page** (Highs) / SOC | **same: notification only, in every mode** (no `[R]`, no `[D]`, no containment trigger) |
| `AIA-NP-Score` | Score | (any) | email SOC (60+ rules) | same. **Never `[R]`** |
| *(Low, B–E)* | — | — | **digest**: the daily scheduled report (section 5) | same |

**Untagged = B.** Set the B policies' Affected Items to "all devices **excluding** groups A, C, D, E and
`AIA-Class-Conflict`" if your version offers an exclude list **[ASSUMPTION]**. Otherwise add every remaining server to `AIA-Class-B` and review membership
monthly. A policy with no affected items at all would also fire on A/C/D/E and add a 7-day block on class E, which
the SPEC doesn't allow.

**Rule → policy timing:** FortiSIEM fires remediation when the incident is created. IIS-based rules see events 3 to
10 minutes late (SPEC timing constraint). The FortiGate block is therefore a **network-wide follow-up**, not a
first-request stop. The first-request stop is the FortiGate IPS (T0) and the EDR.

## 4. Rollout modes (one switch: the remediation actions)

| Mode | What's on |
|---|---|
| **Audit** (about 2 weeks) | All AIA rules active. Notification policies with **email only**. Remediation actions removed (or the policies cloned as `…-Block` and disabled). The FortiGate sensor runs its **Audit** form (`action pass`, **no quarantine**). Nothing is blocked anywhere. Review every incident and tune `<NOT_ALLOW>`, `<APPWRITE>`, `<DEPLOYID>` and the exclusions |
| **Contain-light** | FortiGate IPS sensor promoted **only where the `../fortigate/fortigate_t0.md` prerequisites hold** (exemptions verified incl. `AIA-Non-Public`, real attacker source visible, the quarantining policy fronts only `AIA-QZ-Dest` = verified single-class B/C/D servers, class A and conflicted / untagged destinations behind the log-only sensor, a C+D conflict test passed, expiry tested): rate signatures block + quarantine 7 d; single hits and the base64 signature stay log-only. FortiSIEM `[R]` on the class A High / Medium policies if the district wants it; B–D `[R]` / `[D]` only where an expiring mechanism has been verified (§ 2) |
| **Full** | Same as Contain-light on the FortiSIEM side (FortiSIEM has no isolation). Isolation for C/D/E is switched on in the EDR's own automation, on EDR evidence only |

Before each step up: two weeks with no unexplained incident on the promoted rules, `AIA-Allowlist` reviewed, the block
and unblock tested against a documentation-range IP, and the FortiGate allow-above-deny order verified.

## 5. Digest and score reports (scheduled, email)

**Analytics → Reports → New → Schedule**, both emailed by the built-in report scheduler:
- `AIA Daily Low digest` (07:00 daily, last 24 h): incidents `ruleName REGEXP "^AIA-(10|11n?) Low"`, plus the
  `AIA-SCORE-30*` incidents, plus the **`AIA-05c Hunt`**, **`AIA-05b Hunt`** (base64-looking parameters at tempo)
  and **`AIA-05x Hunt`** (page code with encoded letters) searches (no incident: `aia_rules_fortisiem.md`, AIA-05). Grouped by `srcIpAddr`, `hostName`.
- `AIA class conflicts` (daily): CMDB devices in more than one `AIA-Class-*` group (§ 1). Mailed to the CMDB owner.
- `AIA Score 30 min` (every 30 min): the score report in `aia_rules_fortisiem.md`, "Score report".

## 6. Audit trail and undo

| Action | Audit record | Undo |
|---|---|---|
| Incident | incident list (rule, attributes, time) | Clear the incident with a reason (false positive / tuned) |
| Email | notification history on the incident | — |
| FortiGate block | the incident's remediation history (who/what/when) + FortiGate config-change log | **Incidents → the incident → Actions → Remediate Incident → Unblock** script, or delete the address from the group on the FortiGate. Then add the address to `AIA-Allowlist` if it was a false positive |
| Class A release (`AIA-Block-Hold`) | the release is a person's Unblock on the incident (remediation history) **and** the address added to `AIA-Released` (review 5) | re-add by hand only on new evidence; record who released it and why in the incident |
| Any release of an automated block | Unblock / quarantine delete + `AIA-Released` entry (release watermark: FortiSIEM cannot compare event times, so the released address stays notify-only) | remove it from `AIA-Released` after a person reviewed newer evidence |
| Mode change to Audit | change ticket + the § 7 transition record (the exported block list) | remove the `[R]` / `[D]` actions **and revoke every existing automated block** (§ 7); restore from the exported list only by re-promoting |

Nothing here deletes data, disables accounts, or wipes hosts.

## 7. Block lifecycle: revalidation and the Audit transition (review 5)

Removing the `[R]` action, or taking a server out of `AIA-QZ-Dest`, stops **new** blocks only: quarantine entries and
address-group members made earlier stay active (up to 7 days for the IPS quarantine, indefinitely for
`AIA-Block-Hold`). Every automated block therefore keeps its association and is re-checked on every state change.

**Association kept per block.**
- `AIA-Block-Hold` / B–D `[R]` members: the address object's **comment** carries the incident ID, the targeted host
  name and IP (`hostName` / `destIpAddr`) and the newest supporting event time; FortiSIEM's remediation history keeps
  the same per incident.
- FortiGate IPS quarantine (T0, `../fortigate/fortigate_t0.md`): the quarantine entry carries only the address, so the association
  comes from the IPS logs. The scheduled report **`AIA-Quarantine-Evidence`** (hourly, and run by hand after every
  change) lists, for the last 7 days, every `FortiGate-ips-signature-*` event with `attackName` in (`AIA.Exploit.Tempo`,
  `AIA.WebShell.HeaderCmd.Rate`) and action quarantine, grouped by `srcIpAddr`, with `destIpAddr` / `hostName` (all
  targets) and `MAX(eventTime)`. **These logs are evidence, not state** (review 6): a quarantine that a person
  cleared, or that expired, still has its log for up to 7 days.
- **Current quarantine inventory** (the state; review 6). Read it from the FortiGate itself at the time of the check,
  never from logs: `GET /api/v2/monitor/user/banned?vdom=<vdom>` (the same API family the playbook / revocation use;
  each entry carries `ip_address`, `source` / `method` (IPS) and `created` / `expires`) **[ASSUMPTION: field names per
  FortiOS version]**, or `diagnose user quarantine list`, or GUI **Dashboard → Quarantine Monitor → export**. Save it
  as `aia_qz_inventory_<YYYYMMDD-HHMM>.csv` (`ip,source,created,expires`) with the change ticket; FortiSIEM cannot query
  it, so the revalidation and the Audit check are a short procedure, not a rule.
- **`AIA-Active-Blocks`** = the **intersection**: an inventory entry from IPS whose address has a row in
  `AIA-Quarantine-Evidence` (address match, entry `created` at or after the first qualifying log of that address;
  **every** `destIpAddr` / `hostName` target of that address's rows is kept with it), plus the current members of
  `AIA-Block-Hold` and of the B–D block group with their comments (the group members are read from the FortiGate the
  same way: `GET /api/v2/cmdb/firewall/addrgrp/<group>`). A log row whose address is **not** in the inventory is not an
  active block (cleared or expired) and is dropped. An IPS inventory entry with **no** matching evidence row cannot be
  revalidated (no target): it is revoked like any block without a recorded target, after a person confirms it is not a
  non-AIA quarantine (other IPS sensors / admin bans stay).

**Revalidation (after every change to an `AIA-Class-*` group, `AIA-QZ-Dest`, `AIA-Class-Conflict` or the inventory, and
daily).** Read the current quarantine inventory and build the intersection first. For every row of `AIA-Active-Blocks`
(intersection rows only, with all their stored targets), re-resolve **every** target (host name and every target IP, memberships
combined) against the current CMDB groups and revoke when:
- any target is now in a class conflict (two `AIA-Class-*` groups, or `AIA-Class-Conflict`) or unresolved;
- the targets are now class E only;
- a quarantine (expiring) block has a target that is now class A, untagged, or no longer in `AIA-QZ-Dest`;
- an `AIA-Block-Hold` member's target is no longer exactly class A (the hold exists only for class A);
- **Role hosting (review 6):** any stored target is now in `AIA-Hosting` (every alias re-resolved), **or the blocked
  address itself** is now in `AIA-Hosting-Addresses` - revoke (an `AIA-Block-Hold` member included: a hold never outlives
  the role);
- `AIA-Hosting-Addresses` is empty or its marker `192.0.0.170/32` is missing - revoke **every** AIA block (the role
  cannot be resolved: fail closed);
- the block has no recorded target (cannot be revalidated).
Revoke = FortiGate **Quarantine Monitor → delete** (or `diagnose user quarantine delete src4 <ip>` / `POST
/api/v2/monitor/user/banned/clear_users`) for the quarantine; **Remediate Incident → Unblock** (or delete the member and
address object) for the group. Record the reason on the incident. A revocation is not a human release: it writes no
`AIA-Released` entry, so newer qualifying evidence can block again once the inventory allows it.

**Audit transition.** Entering Audit (or leaving the FortiGate quarantine for the log-only sensor) is one audited change:
1. read the current quarantine inventory and the block-group members, build `AIA-Active-Blocks` (the intersection) and
   export it (the record of what was revoked; keep it with the change ticket);
2. set the quarantining sensor entry back to `action pass` / no quarantine and remove the `[R]` / `[D]` actions;
3. clear every AIA quarantine entry listed in the export and remove every member of `AIA-Block-Hold` and of the B–D
   block group that the export lists (only AIA entries: other quarantines stay);
4. re-read the **current** quarantine inventory and the block-group members and rebuild the intersection: it must list
   nothing (review 6: the check runs on the inventory, so the 7 days of historical IPS logs no longer keep it from
   ever being empty; the logs alone are expected to remain).

**Test (DEPLOY Phase 2, before every promotion and after any change to this procedure).** In a lab or on a test VIP:
quarantine a documentation address through the rate signature (behind a test `AIA-QZ-Dest` server), add that server to
a second class group: revalidation lists it and the quarantine is cleared. Re-create it, switch to Audit: the Quarantine
Monitor and both block groups hold no AIA entry. Release a class A hold by hand and add the address to `AIA-Released`:
replaying the same old event creates an incident but no block.
