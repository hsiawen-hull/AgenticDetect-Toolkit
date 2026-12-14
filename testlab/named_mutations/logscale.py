"""2026-12-13 named mutations (LogScale): FINGERPRINT 24-h lookback / counted once / never in the step stream / never a
web post-step request, per-host keying of every window, NETRECON thresholds, exclusions, LDAP child lineage and
precedence. Each must make the named emulation's scoped drift check fail."""
MUTATIONS = [
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', 'first_60m - 86400000', 'first_60m - 172800000'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| fp_ok := if(array:length("fp_in[]") > 0, then=1, else=0)', '| fp_ok := array:length("fp_in[]")'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| steps_60m >= 3 or (steps_60m >= 2 and fp_ok = 1)', '| steps_60m >= 3 or (steps_60m >= 1 and fp_ok = 1)'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '  or ($"AIA-14 rows"())          // 2026-12-13', '  or ($"AIA-14 rows"()) or ($"AIA-FP rows"())          // 2026-12-13'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| step!=*                                                          // WEBSTEP gave no step', '                                                          // WEBSTEP gave no step'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| groupBy([seq_host], function=slidingTimeWindow([count(step, distinct=true, as=steps_60m)', '| groupBy([via], function=slidingTimeWindow([count(step, distinct=true, as=steps_60m)'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', 'CommandLine=/\\bnet1?(\\.exe)?\\s+(user|group|accounts|view)\\b.*\\s\\/do(main)?\\b|\\bnltest(\\.exe)?\\b|\\bdsquery(\\.exe)?\\b|\\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\\b|\\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\\b|\\binvoke-(sharefinder|userhunter)\\b|\\bfind-localadminaccess\\b|\\b(nmap|masscan|portqry|adfind|sharphound)(\\.exe)?\\b|\\bfor\\s+\\/l\\b.*\\bping\\b|\\b1\\.\\.\\d+\\s*\\|\\s*(%|foreach-object)\\s*.*\\b(test-connection|test-netconnection|ping)\\b|_ldap\\._tcp/i | step := "NETRECON" ;', 'CommandLine=/\\bnet1?(\\.exe)?\\s+(user|group|accounts|view)\\b.*\\s\\/do(main)?\\b|\\bnltest(\\.exe)?\\b|\\bdsquery(\\.exe)?\\b|\\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\\b|\\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\\b|\\binvoke-(sharefinder|userhunter)\\b|\\bfind-localadminaccess\\b|\\b(nmap|masscan|portqry|adfind|sharphound)(\\.exe)?\\b|\\bfor\\s+\\/l\\b.*\\bping\\b|\\b1\\.\\.\\d+\\s*\\|\\s*(%|foreach-object)\\s*.*\\b(test-connection|test-netconnection|ping)\\b|_ldap\\._tcp/i | step := "RECON" ;'),
    # 2026-12-13 (design decision: targeted probing only): (a) exploit-shaped broadened to enumeration / no longer required; (b) N
    # raised, breadth keyed per (source, host), the 4xx probes dropped from the breadth
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| fp_x=1 or test(fp_breadth <= 2)', '| fp_x=1 or test(fp_breadth <= 3)'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| fp_x=1 or test(fp_breadth <= 2)', '| fp_x=1 or fp_x=0 or test(fp_breadth <= 2)'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', 'u=/”|“|＂|Shared.Sub', 'u=/WinSxS|aspnet_webadmin|”|“|＂|Shared.Sub'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| groupBy([source.ip], function=count(fp_bsrv, distinct=true, as=fp_breadth), limit=max)',
     '| groupBy([source.ip, host.name], function=count(fp_bsrv, distinct=true, as=fp_breadth), limit=max)'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| test(http.response.status_code >= 400 and http.response.status_code < 500) or url.path=/WinSxS',
     '| url.path=/WinSxS'),
    ('logscale_AIA-05', 'crowdstrike/aia_logscale.md', 'prev.source.ip == source.ip and prev.host.name == host.name and ', 'prev.source.ip == source.ip and '),
    ('logscale_AIA-03w', 'crowdstrike/aia_logscale.md', '| sort(field=[source.ip, host.name, @timestamp], order=[asc, asc, asc], limit=200000)\n| neighbor(include=[source.ip, host.name, @timestamp], prefix=prev)\n| neighbor(include=[source.ip, host.name, @timestamp], prefix=next, direction=succeeding)', '| sort(field=[source.ip, @timestamp], order=[asc, asc], limit=200000)\n| neighbor(include=[source.ip, @timestamp], prefix=prev)\n| neighbor(include=[source.ip, @timestamp], prefix=next, direction=succeeding)'),
    ('logscale_AIA-07', 'crowdstrike/aia_logscale.md', '| test(src == prev.src and srv == prev.srv)          // 2026-12-13', '| test(src == prev.src)          // 2026-12-13'),
    ('logscale_AIA-07', 'crowdstrike/aia_logscale.md', '| groupBy([source.ip, host.name], function=slidingTimeWindow([count(build, distinct=true, as=builds_5m)], span=5m), limit=max)', '| groupBy([source.ip], function=slidingTimeWindow([count(build, distinct=true, as=builds_5m)], span=5m), limit=max)'),
    ('logscale_AIA-09', 'crowdstrike/aia_logscale.md', '| groupBy([src, srv], function=slidingTimeWindow([count(as=w_n)', '| groupBy([src], function=slidingTimeWindow([count(as=w_n)'),
    ('logscale_AIA-08', 'crowdstrike/aia_logscale.md', '| groupBy([aid], function=slidingTimeWindow([{kind="child" | count(as=children_before)}], span=2m), limit=max)', '| bucket(span=2m, field=[aid], function=[{kind="child" | count(as=children_before)}])'),
    ('logscale_AIA-14', 'crowdstrike/aia_logscale.md', '| groupBy([nr_host, via], function=slidingTimeWindow([count(nr_dst, distinct=true, as=ips_5m)', '| groupBy([via], function=slidingTimeWindow([count(nr_dst, distinct=true, as=ips_5m)'),
    ('logscale_AIA-14', 'crowdstrike/aia_logscale.md', '| ips_5m >= 20 or ports_5m >= 15 or ldap_5m >= 30', '| ips_5m >= 5 or ports_5m >= 15 or ldap_5m >= 30'),
    ('logscale_AIA-14', 'crowdstrike/aia_logscale.md', '| accts_10m >= 10', '| accts_10m >= 3'),
    ('logscale_AIA-14', 'crowdstrike/aia_logscale.md', '| role!=/(^|;)\\s*(scanner|management|dc)\\s*(;|$)/i\n', '\n'),
    ('logscale_AIA-14', 'crowdstrike/aia_logscale.md', '| case { nr_port=/^(389|636|3268|3269)$/ worker_child=1 | ldap := 1', '| case { nr_port=/^(389|636|3268|3269)$/ | ldap := 1'),
]
