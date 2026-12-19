# is_ip_rfc1918() in the Kamailio ipops module accepts hostnames that start with a private address

**Author:** Adam Bedard, Security Researcher
**Product:** Kamailio SIP server, `ipops` module (https://github.com/kamailio/kamailio)
**Affected:** releases before 6.1.6 and 6.0.9 (tested on 6.1.4, commit `8ba64657f3`; the parser source is unchanged since 2016, so older releases share it). The 5.8 branch has not received the fix.
**Fixed:** 6.0.9, and on the 6.1 branch (see the note on 6.1.6 below). Fix commit `8404aa3ae5` on master (2026-10-23), backported to 6.1 (`51fffc1298`) and 6.0 (`6d4b77ab52`) on 2026-10-26; see [kamailio/kamailio#5045](https://github.com/kamailio/kamailio/pull/5045)
**Published:** 2026-12-19

| CVE | Function | Type | CVSS 3.1 |
|---|---|---|---|
| [CVE-2026-155636](https://www.cve.org/CVERecord?id=CVE-2026-155636) | `is_ip_rfc1918()` | Improper input validation (CWE-20) | 5.3 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` |

If a routing script uses `is_ip_rfc1918()` to decide whether a destination is a private address,
update to 6.0.9, or on 6.1 to the first release after 6.1.6. Until then, require `is_pure_ip()` on
the same value as well.

I reported this privately to the Kamailio security team on 2026-10-11, and they fixed it in
October. They closed the report without requesting a CVE, so I asked VulnCheck for one, which
assigned CVE-2026-155636.

## The bug

The module guide says `is_ip_rfc1918()` returns true when its argument is a private IPv4 address.
The function is backed by a Ragel parser in `src/modules/ipops/rfc1918_parser.rl`. The parser set its
match flag as soon as it had read a private address prefix, and `rfc1918_parser_execute()` returned
that flag without checking that the whole string had been consumed. Anything after the address was
ignored.

On 6.1.4 the function returned true for all of these:

```
10.1.2.3.attacker.invalid
192.168.1.2.attacker.invalid
10.1.2.3:5060
10.1.2.3x
```

and false for `8.8.8.8`. The first two are DNS hostnames, not addresses. `is_pure_ip()` correctly
rejects them.

## Impact

This matters when a script uses the function as a destination check, for example to allow
forwarding only to private addresses:

```
if (is_ip_rfc1918("$rd")) {
    forward();
    exit;
}
sl_send_reply("403", "Forbidden");
```

Someone who controls a domain can send a request whose Request-URI host is
`10.1.2.3.attacker.example`, point that name at any address they like, and the check passes. In an
isolated lab on 6.1.4, a route like the one above forwarded an OPTIONS request for
`10.1.2.3.attacker.test` to a receiver on a non-private address. The control, `8.8.8.8.attacker.test`,
resolved to the same receiver and was refused with 403 and never reached it.

What was shown is a bypass of that one check, which I scored as low integrity impact. The forwarded
host's response was not tested, so no information disclosure is claimed, and the default
`kamailio.cfg` does not call this function. Deployments that check the destination some other way
as well are not affected.

## Fix

The fix (`8404aa3ae5`) adds a check that the whole input was consumed before the parser reports a match.

**6.1.6 note.** The fix as first released compared two parser variables that were never set, so in
6.1.6 `is_ip_rfc1918()` returns false for every input, private addresses included
([kamailio/kamailio#5177](https://github.com/kamailio/kamailio/issues/5177)). That fails closed: a
route gated on it refuses everything. It was fixed on 2026-11-25 on master (`8e4f4e7bb3`) and on the 6.1
branch (`3aec6a7ab3`), after 6.1.6 was tagged. 6.0.9 includes the corrected code.

## Timeline

- 2026-10-11: reported to the Kamailio security team (GitHub private advisory)
- 2026-10-23: fix committed to master
- 2026-10-26: backported to 6.1 and 6.0; report closed as addressed, without a CVE
- 2026-11-25: 6.1.6 released; regression reported in #5177 and fixed on master and 6.1 the same day
- 2026-11-30: 6.0.9 released
- 2026-12-17: CVE requested from VulnCheck
- 2026-12-18: CVE-2026-155636 published
- 2026-12-19: this write-up published
