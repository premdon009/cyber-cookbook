# Burp Suite

**What:** intercepting web proxy for inspecting and tampering HTTP(S) · **Team:** both · **Platforms:** Linux / Windows / macOS (JVM) · **Docs:** <https://portswigger.net/burp/documentation> · **Licence:** Community Edition free (no active scanner, throttled Intruder)

## When to reach for it
- You want to see and modify every request a web app sends.
- You are working through [Web Security Academy](https://portswigger.net/web-security) labs.

## Core commands
```text
Proxy  -> intercept, edit, forward a request
Repeater -> replay one request, tweak a parameter, compare responses
Intruder -> iterate a payload position (throttled in CE)
Decoder/Comparer -> encode/decode, diff two responses
```

## Output: how to read it
HTTP history is your audit trail; status-code and length changes in Repeater reveal logic flaws.
Highlight a value → "send to" the right tool.

## Detection / footprint
Traffic looks like a browser but at machine speed and with odd parameter values — WAF/RASP logs show
repeated requests to one endpoint with mutating params. Test only apps you are authorised to — see [ethics & legal](../ethics-and-legal.md).

## Gotchas
- Install Burp's CA cert in the browser or HTTPS breaks.
- Community Edition has no automated scanner and a throttled Intruder — fine for learning, not bulk.

See the recipe: [Web deep dives](../30-red-team/web-deep-dives.md).
