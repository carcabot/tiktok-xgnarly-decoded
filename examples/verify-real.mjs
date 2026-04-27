// Decode a real, captured production X-Gnarly and pretty-print every field.
//
// Run from the repo root:
//   node examples/verify-real.mjs

import { decode } from "../src/decode.js";

const REAL_XGNARLY =
  "M/CGADdCoQEb1ebJzonIfz4bCudlNhKo2h0-oS5gFYZ8oKyes9gexWyBJd7Xy3M9P2j1CRW2vrRJk9f1BI-nZ0hnl3m/0V//nIH1WMOICofRo5au8WC7FvhfEqO7dmwRsxj/P9SqzrIV7jIKRqyQtkHw41V3llJXgbjOla2N49NYJ/IUlfPaTTGf/YL1JMayHsp05iZFLVXW2ySPnhSmNbf3W8Zebg2inBPfmX-plG6MXfwlgY1C6APGZCz3jsuSxP/o7CMiJ0qijqDGPw5MNRHkcaanIcQyj2VGpPofu0il5JD2Y/6ceZmkUQYq1GNw6VZuTpa1RZ==";

const FIELD_NAMES = {
  0: "XOR header (XOR of all int fields)",
  1: "constant 65",
  2: "ubcode (endpoint type)",
  3: "MD5 of queryString",
  4: "MD5 of body",
  5: "MD5 of userAgent",
  6: "timestamp_seconds",
  7: "build constant",
  8: "timestamp_ms low 31 bits",
  9: "X-Gnarly version",
  10: "webmssdk version",
  11: "constant 1",
  12: "totalXHRRequests + totalFetchRequests",
  13: "interceptedXHR + interceptedFetch",
  14: "(field_1 << 16) | random_uint16",
  15: "random_uint32",
};

const { fields, keyStart, rounds } = decode(REAL_XGNARLY);

console.log(`keyStart = ${keyStart} (offset of embedded 48-byte key in cipher)`);
console.log(`rounds   = ${rounds} (ChaCha quarter-round iterations)`);
console.log("");
console.log("Decoded fields:");
console.log("───────────────");
for (const k of Object.keys(fields).sort((a, b) => +a - +b)) {
  const name = FIELD_NAMES[k] ?? "(unknown)";
  console.log(`  ${String(k).padStart(2)} (${name}): ${JSON.stringify(fields[k])}`);
}
