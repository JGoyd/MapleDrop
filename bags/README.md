# Bags

Decoded contents of `pancake.apple.com` bag responses captured during the
analysis. Each bag is an Apple-served plist payload retrieved from a URL
of the form:

    /bags/maple/355f5e74848522db142812706d3559c35daf9f66536507b4f5bf7ad3e1f68575/{leaf}

or, for the `default` leaf, from `/cmremoteconfig/2/default`.

## Files in this directory

| File | Description |
|---|---|
| `<leaf>_inner.plist` | The inner plist extracted from the `<key>bag</key>` base64 wrapper |
| `raw_responses/request_<id>_<leaf>_raw.plist` | The full original HTTP response body, as served by Apple |
| `SHA256SUMS` | SHA256 of every file in this directory and `raw_responses/` |

## Bag inventory

| Leaf | Last-Modified | Size | Server IP (observed) |
|---|---|---|---|
| `ca` | Tue, 14 Oct 2025 21:01:30 GMT | 5,668 bytes | `2607:fb90:c115:180::2` |
| `coremedia` | Thu, 12 Feb 2026 22:28:31 GMT | 43,946 bytes | `2607:fb90:c12f:180::1` |
| `default` | Tue, 14 Oct 2025 21:00:59 GMT | 25,110 bytes | `2620:149:a10:f000::149` |
| `mexp` | Mon, 16 Feb 2026 17:47:07 GMT | 3,808 bytes | `17.253.21.148` |
| `nimbus` | Mon, 12 Jan 2026 16:40:52 GMT | 49,402 bytes | `2607:fb90:c110:180::1` |
| `repo` | Mon, 06 Apr 2026 16:28:05 GMT | 52,734 bytes | `2607:fb90:c12f:180::1` |
| `tu` | Tue, 14 Oct 2025 21:01:36 GMT | 8,876 bytes | `17.253.21.135` |
| `wings` | Mon, 16 Feb 2026 17:47:07 GMT | 15,324 bytes | `17.253.21.148` |

## Verification

From this directory:

    sha256sum -c SHA256SUMS

To decode an inner bag:

    python3 -c "import plistlib; print(plistlib.loads(open('nimbus_inner.plist','rb').read()).keys())"

To re-derive the inner bag from the raw HTTP response:

    python3 -c "import plistlib, base64; outer=plistlib.loads(open('raw_responses/request_29501_nimbus_raw.plist','rb').read()); inner=base64.b64decode(outer['bag']); open('/tmp/derived.plist','wb').write(inner)"
    diff /tmp/derived.plist nimbus_inner.plist

## Notes

- Six leaves are static (`Last-Modified` between Oct 2025 and Feb 2026).
- The `repo` leaf was last modified the day of the capture (2026-04-06).
- The `default` bag (`/cmremoteconfig/2/default`) was observed at two
  separate points in the capture window. Both fetches returned identical
  content (same SHA256), so only one decoded copy is stored here. Both
  raw HTTP responses are preserved in `raw_responses/`.
- No `Content-Signature`, `X-Apple-Signature`, or equivalent integrity
  header was present on any response.

