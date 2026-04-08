To: product-security@apple.com
To: abuse@t-mobile.com, security@t-mobile.com
Subject: Unsigned iOS telemetry-filter delivery via pancake.apple.com on T-Mobile address space

This is an anonymous architectural disclosure. No device compromise is
alleged. Each finding is independently reproducible from a single HTTPS
capture against `pancake.apple.com`.

## What was observed

iOS `rtcreportingd` fetches plist-encoded "bag" payloads from
`pancake.apple.com` under `/bags/maple/{sha256}/{leaf}`. The bags contain
filter rules (`==SHARED_FILTERS_*`) applied to telemetry from at least
five Apple client pipelines (`com.apple.imagent`, `com.apple.aaa`,
`com.apple.aaa.dnu`, `com.apple.C2ReportMetrics`, `com.apple.groupkit`)
before POST to `https://metrics.icloud.com/rtc/v1`.

## Properties of concern

1. **No content signature.** Bag responses carry TLS-level integrity only.
   No `Content-Signature`, `X-Apple-Signature`, or equivalent header is
   present. Whoever can serve content for `pancake.apple.com` controls the
   filter rules applied to on-device telemetry.

2. **Served from T-Mobile USA address space.** `pancake.apple.com`
   resolves into `2607:fb90::/28` (TMOV6-1) and `2607:7700::/32` (TMO2),
   both registered to T-Mobile USA, Inc. (AS21928), fronted by an
   Apple-operated CDN node identified in `Via:` headers as
   `tmobileusa-usdal1a-fe-003.ec.edge.apple`. No Apple developer or
   privacy documentation describes this arrangement.

3. **Provenance stripping.** Every pipeline removes the same five
   framework provenance fields (`_clientName`, `_clientVersion`,
   `_sender`, `_sessionID`, `_reportVers`) before upload, while
   preserving content fields (hostnames, URIs, byte counts, sync state,
   auth state) and a caller-settable `processName`.

4. **Single privileged daemon, broad scope.** `rtcreportingd` fetches
   configuration for subsystems unrelated to RTC reporting (`coremedia`,
   `nimbus`, `wings`, `mexp`, `tu`, `ca`) in addition to the `repo` leaf,
   which rotates daily.

## Asks

- **Apple:** Publish content-level signatures and canonical SHA256
  hashes for bag leaves. Document the operational basis for serving
  `pancake.apple.com` from carrier address space, the scope of
  `rtcreportingd`'s configuration fetches, and the threat model behind
  removing framework provenance fields from telemetry uploaded to
  Apple's own pipelines.

- **T-Mobile:** Confirm or deny the hosting arrangement for
  `tmobileusa-usdal1a-fe-003.ec.edge.apple` inside TMOV6-1 / TMO2, and
  document the legal basis under which a carrier network hosts
  telemetry-control infrastructure for a device vendor.

## Reproduction

Any iOS device with HTTPS interception (e.g. Proxyman with the
device-trusted root cert) capturing `pancake.apple.com` will yield
the bag payloads within 24h. Decode: outer plist → base64 `bag` field
→ inner plist → `shared_values` / `release.splunk.clients`. WHOIS via
ARIN RDAP on the resolved addresses confirms network attribution.
`Via:` header on any response confirms CDN identity.

No reply expected or required. This notice is sent so that both
organizations have the opportunity to clarify the architecture in
public on their own timeline.
