const test = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");

const {
  parsePositiveInt,
  idParam,
  parseCoordinates,
  validateSosPayload,
} = require("../middleware/validate");

test("parsePositiveInt accepts only positive whole numbers", () => {
  assert.equal(parsePositiveInt("42"), 42);
  assert.equal(parsePositiveInt(7), 7);
  for (const bad of ["abc", "1.5", "-3", "0", "", " ", "1; DROP TABLE users", undefined, null, {}, "99999999999999999999"]) {
    assert.equal(parsePositiveInt(bad), null, `should reject ${JSON.stringify(bad)}`);
  }
});

test("parseCoordinates requires a complete pair inside the valid range", () => {
  assert.deepEqual(parseCoordinates("10.8", "106.7"), { latitude: 10.8, longitude: 106.7 });
  assert.deepEqual(parseCoordinates(0, 0), { latitude: 0, longitude: 0 });
  assert.equal(parseCoordinates("91", "10"), null);
  assert.equal(parseCoordinates("10", "181"), null);
  assert.equal(parseCoordinates("abc", "10"), null);
  assert.equal(parseCoordinates("10", undefined), null);
  assert.equal(parseCoordinates("", ""), null);
});

const validBody = { location: "Quan 7, TP HCM", description: "Nuoc ngap den ngực" };

test("SOS payload: minimal valid body gets defaults", () => {
  const r = validateSosPayload(validBody);
  assert.equal(r.ok, true);
  assert.deepEqual(r.value, {
    location: "Quan 7, TP HCM",
    description: "Nuoc ngap den ngực",
    urgency: "medium",
    latitude: null,
    longitude: null,
  });
});

test("SOS payload: coordinates sent as multipart strings become numbers, zero is kept", () => {
  const r = validateSosPayload({ ...validBody, latitude: "0", longitude: "106.7", urgency: "critical" });
  assert.equal(r.ok, true);
  assert.equal(r.value.latitude, 0);
  assert.equal(r.value.longitude, 106.7);
  assert.equal(r.value.urgency, "critical");
});

test("SOS payload: rejects missing or blank text fields", () => {
  assert.equal(validateSosPayload({}).ok, false);
  assert.equal(validateSosPayload({ ...validBody, location: "   " }).ok, false);
  assert.equal(validateSosPayload({ ...validBody, description: 123 }).ok, false);
});

test("SOS payload: rejects unknown urgency, bad or half coordinates, oversized text", () => {
  assert.equal(validateSosPayload({ ...validBody, urgency: "whenever" }).ok, false);
  assert.equal(validateSosPayload({ ...validBody, latitude: "95", longitude: "10" }).ok, false);
  assert.equal(validateSosPayload({ ...validBody, latitude: "10" }).ok, false);
  assert.equal(validateSosPayload({ ...validBody, latitude: "x", longitude: "y" }).ok, false);
  assert.equal(validateSosPayload({ ...validBody, location: "a".repeat(501) }).ok, false);
  assert.equal(validateSosPayload({ ...validBody, description: "a".repeat(2001) }).ok, false);
});

test("idParam answers 400 with the standard JSON shape and never reaches the handler", async () => {
  const app = express();
  const router = express.Router();
  let reached = 0;
  router.param("id", idParam);
  router.put("/:id/complete", (req, res) => {
    reached += 1;
    res.json({ success: true, id: req.params.id });
  });
  app.use("/api/sos", router);

  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}/api/sos`;
  try {
    const bad = await fetch(`${base}/abc/complete`, { method: "PUT" });
    assert.equal(bad.status, 400);
    assert.deepEqual(await bad.json(), { success: false, message: "Invalid id." });
    assert.equal(reached, 0);

    const good = await fetch(`${base}/12/complete`, { method: "PUT" });
    assert.equal(good.status, 200);
    assert.equal(reached, 1);
  } finally {
    server.close();
  }
});
