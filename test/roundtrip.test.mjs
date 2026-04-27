import { test } from "node:test";
import { strict as assert } from "node:assert";
import { encode } from "../src/encode.js";
import { decode } from "../src/decode.js";

// Encode→decode round-trip. Random nonces (fields 14, 15) and the
// embedded 48-byte key are non-deterministic, so we override them with
// fixed bytes to make this test fully reproducible.

test("round-trip: structural fields preserved across encode→decode", () => {
  const queryString =
    "WebIdLastTime=1777300000&aid=1988&secUid=MS4wLjABAAAA&count=16&cursor=0";
  const body = "";
  const userAgent =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15";
  const counters = {
    totalXHRRequests: 11,
    totalFetchRequests: 7,
    interceptedXHRRequests: 4,
    interceptedFetchRequests: 1,
  };

  const xg = encode(queryString, body, userAgent, counters, {
    timestampMs: 1777300000000,
    ubcode: 4,
    sdkVersion: "1.0.0.368",
    randomKey: Uint8Array.from(new Array(48).fill(0).map((_, i) => i)),
    randomLow16: Uint8Array.of(0xab, 0xcd),
    random32: Uint8Array.of(0x11, 0x22, 0x33, 0x44),
  });

  // Length stable for fixed inputs (sanity, not strictly required).
  assert.ok(xg.length >= 320 && xg.length <= 340, `unexpected length ${xg.length}`);

  const { fields } = decode(xg);
  // Deterministic fields
  assert.equal(fields[1], 65);
  assert.equal(fields[2], 4);
  assert.equal(fields[5], "1c496cfd2920c98eca0c0b44de07a3a9"); // md5 of the UA
  assert.equal(fields[6], 1777300000);
  assert.equal(fields[7], 3181061566);
  assert.equal(fields[9], "5.1.3-ZTCA");
  assert.equal(fields[10], "1.0.0.368");
  assert.equal(fields[11], 1);
  assert.equal(fields[12], 18); // 11 + 7
  assert.equal(fields[13], 5); // 4 + 1
  // Field 14 = (65 << 16) | 0xABCD
  assert.equal(fields[14], (65 << 16) | 0xabcd);
  // Field 15 = 0x11223344
  assert.equal(fields[15], 0x11223344);
  // Field 4 must be md5("") not the all-FF sentinel
  assert.equal(fields[4], "d41d8cd98f00b204e9800998ecf8427e");
});

test("round-trip: two encode calls with same inputs but different randomness produce same fields", () => {
  const args = ["q=1", "", "UA", { totalXHRRequests: 2 }];
  const a = decode(
    encode(...args, {
      timestampMs: 1700000000000,
      randomKey: Uint8Array.from(new Array(48).fill(1)),
      randomLow16: Uint8Array.of(0, 1),
      random32: Uint8Array.of(2, 3, 4, 5),
    }),
  ).fields;
  const b = decode(
    encode(...args, {
      timestampMs: 1700000000000,
      randomKey: Uint8Array.from(new Array(48).fill(2)),
      randomLow16: Uint8Array.of(0, 1),
      random32: Uint8Array.of(2, 3, 4, 5),
    }),
  ).fields;
  // Most fields stable except XOR header (0) which depends on integer fields
  // including random fields 14/15. Here those are pinned, so even field 0
  // should match.
  for (const k of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0]) {
    assert.equal(a[k], b[k], `field ${k} drifted`);
  }
});
