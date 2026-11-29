import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import test from "node:test";
import { qrSampleSize } from "../apps/local-ui/src/qrSampleSize.ts";

const requireUi = createRequire(new URL("../apps/local-ui/package.json", import.meta.url));
const requireQr = createRequire(requireUi.resolve("qrcode"));
const qrCode = requireUi("qrcode");
const decode = requireUi("jsqr");
const { PNG } = requireQr("pngjs");

test("image scanning preserves the module raster of dense exported invites", async () => {
  const data = Array.from({ length: 64 }, (_, i) =>
    createHash("sha256").update("invite fixture " + i).digest("base64url"),
  ).join("");
  const invite = "pigeon://invite?v=2&data=" + data;
  const qr = PNG.sync.read(await qrCode.toBuffer(invite, {
    width: 1024, margin: 3, errorCorrectionLevel: "L",
  }));
  const [width, height] = qrSampleSize(qr.width, qr.height, true);
  assert.deepEqual([width, height], [1024, 1024]);
  const result = decode(new Uint8ClampedArray(qr.data), width, height, { inversionAttempts: "attemptBoth" });
  assert.equal(result?.data, invite);
});

test("camera frames and larger uploads are bounded while keeping aspect ratio", () => {
  assert.deepEqual(qrSampleSize(1920, 1080), [900, 506]);
  assert.deepEqual(qrSampleSize(4096, 2048, true), [1024, 512]);
});
