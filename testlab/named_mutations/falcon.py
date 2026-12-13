"""2026-12-13 named mutations (Falcon IOA): the NETRECON command form in STEPS_ABOVE_VERIFY (a marker on a NETRECON line
is that NETRECON step only - one activity = one step)."""
MUTATIONS = [
    ('falcon_AIA-01', 'crowdstrike/falcon_custom_ioa.md', 'jspx)\\b|\\bnet1?(\\.exe)?\\s+(user|group|accounts|view)\\b.*\\s/do(main)?\\b|\\bnltest(\\.exe)?\\b|\\bdsquery(\\.exe)?\\b|\\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\\b|\\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\\b|\\binvoke-(sharefinder|userhunter)\\b|\\bfind-localadminaccess\\b|\\b(nmap|masscan|portqry|adfind|sharphound)(\\.exe)?\\b|\\bfor\\s+/l\\b.*\\bping\\b|\\b1\\.\\.\\d+\\s*\\|\\s*(%|foreach-object)\\s*.*\\b(test-connection|test-netconnection|ping)\\b|_ldap\\._tcp|\\bnet1?', 'jspx)\\b|\\bnet1?'),
]
