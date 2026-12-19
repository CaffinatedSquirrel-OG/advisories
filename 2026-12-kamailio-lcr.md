# Stack out-of-bounds write in the Kamailio LCR module, fixed in 6.1.6 and 6.0.9

**Author:** Adam Bedard, Security Researcher
**Product:** Kamailio SIP server, `lcr` module (https://github.com/kamailio/kamailio)
**Affected:** releases before 6.1.6 and 6.0.9 (tested on 6.1.4, commit `8ba64657f3`; the same unbounded loop is present in 5.0.0). The 5.8 branch has not received the fix.
**Fixed:** 6.1.6 and 6.0.9, via [kamailio/kamailio#5076](https://github.com/kamailio/kamailio/pull/5076) (master `294f25a0f9`, 6.1 `2035c1586c`, 6.0 `5b354d61de`, all 2026-11-04)
**Published:** 2026-12-17

If you use the `lcr` module, update to 6.1.6 or 6.0.9 or later.

| CVE | Function | Type | CVSS 3.1 |
|---|---|---|---|
| [CVE-2026-155679](https://www.cve.org/CVERecord?id=CVE-2026-155679) | `ki_load_gws_furi()` (`load_gws()`) | Stack out-of-bounds write (CWE-787) | 5.9 `AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H` |

I reported this privately to the Kamailio security team on 2026-10-11, and they fixed it on 2026-11-04.
They decided not to request a CVE, so I asked VulnCheck for one, which assigned CVE-2026-155679
(published 2026-12-18; its record scores it 7.5).

## The bug

`src/modules/lcr/lcr_mod.h` sets `MAX_NO_OF_GWS` to 128. `ki_load_gws_furi()`, the function behind
`load_gws()`, collected the gateways matching a request into a fixed stack array:

```c
struct matched_gw_info matched_gws[MAX_NO_OF_GWS + 1];
```

The loop that fills it appended one entry for every eligible rule target and incremented the index
without checking it against that size. Sorting and duplicate removal only happened afterwards. When
more than 129 targets matched a single request, the loop wrote past the end of the array.

The number of matching targets comes from the LCR tables, not from the request. What the sender
controls is the Request-URI user part, which `load_gws()` matches against the rule prefixes. So a
request can reach the overflow when a deployment calls `load_gws()` on it and some prefix in its
routing data has more than 129 targets. `lcr_gw_count`, which the module guide shows set to 1024,
sizes the gateway table but did not bound this array. Many rule rows pointing at the same gateway
also reach it, so exceeding 128 distinct gateways is not required.

## Impact

On 6.1.4 with 160 matching targets, the worker processing the request died with SIGSEGV, and the
main process then shut the server down. A 129-target control was handled normally. The bytes
written are gateway-match records built from the routing data, not attacker-supplied data, and
code execution was not demonstrated. The score above treats this as a remote denial of service
with high attack complexity: the routing data has to contain a prefix with more than 129 targets,
and the request has to reach `load_gws()` before any authentication the deployment applies.

## Fix

The fix (#5076) allocates the match array dynamically, sized to the number of targets, instead of
using a fixed 129-entry stack array.

## Timeline

- 2026-10-11: reported to the Kamailio security team (GitHub private advisory)
- 2026-10-19: acknowledged
- 2026-11-04: fix merged to master, 6.1 and 6.0; advisory closed. The security team said a CVE is not planned for now.
- 2026-11-25: 6.1.6 released
- 2026-11-30: 6.0.9 released
- 2026-12-17: this write-up published; CVE requested
- 2026-12-18: CVE-2026-155679 published
