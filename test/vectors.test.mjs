import { test } from "node:test";
import { strict as assert } from "node:assert";
import { decode } from "../src/decode.js";

// Real X-Gnarly captured from a production TikTok page session (April 2026).
// Decodes to the ZTCA payload referenced throughout the README.
const REAL_XGNARLY =
  "M/CGADdCoQEb1ebJzonIfz4bCudlNhKo2h0-oS5gFYZ8oKyes9gexWyBJd7Xy3M9P2j1CRW2vrRJk9f1BI-nZ0hnl3m/0V//nIH1WMOICofRo5au8WC7FvhfEqO7dmwRsxj/P9SqzrIV7jIKRqyQtkHw41V3llJXgbjOla2N49NYJ/IUlfPaTTGf/YL1JMayHsp05iZFLVXW2ySPnhSmNbf3W8Zebg2inBPfmX-plG6MXfwlgY1C6APGZCz3jsuSxP/o7CMiJ0qijqDGPw5MNRHkcaanIcQyj2VGpPofu0il5JD2Y/6ceZmkUQYq1GNw6VZuTpa1RZ==";

const EXPECTED = {
  0: 1714499692,
  1: 65,
  2: 4,
  3: "7f418a059123f87e4cb05229fb63a148",
  4: "d41d8cd98f00b204e9800998ecf8427e",
  5: "1c496cfd2920c98eca0c0b44de07a3a9",
  6: 1777294493,
  7: 3181061566,
  8: 396884628,
  9: "5.1.3-ZTCA",
  10: "1.0.0.368",
  11: 1,
  12: 118,
  13: 15,
  14: 4315201,
  15: 2778950567,
};

test("decodes the real production X-Gnarly to all 16 expected fields", () => {
  const { fields } = decode(REAL_XGNARLY);
  for (const k of Object.keys(EXPECTED)) {
    assert.equal(fields[k], EXPECTED[k], `field ${k} mismatch`);
  }
  assert.equal(Object.keys(fields).length, 16, "expected exactly 16 fields");
});

test("rejects bad magic byte", () => {
  assert.throws(() => decode("xxxxAAAAAAAA"), /magic byte/);
});
