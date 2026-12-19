const test = require("node:test");
const assert = require("node:assert/strict");

const { canViewLiveLocation } = require("../middleware/locationAccess");

/** A fake pg client that records queries and answers with a fixed `allowed` value. */
function fakeDb(allowed) {
  const calls = [];
  return {
    calls,
    async query(text, params) {
      calls.push({ text, params });
      return { rows: [{ allowed }] };
    },
  };
}

test("a user can always read their own location, without touching the database", async () => {
  const db = fakeDb(false);
  assert.equal(await canViewLiveLocation(db, { id: 5, role: "citizen" }, 5), true);
  assert.equal(db.calls.length, 0);
});

test("admins and rescuers may read any user's location", async () => {
  const db = fakeDb(false);
  assert.equal(await canViewLiveLocation(db, { id: 1, role: "admin" }, 9), true);
  assert.equal(await canViewLiveLocation(db, { id: 2, role: "rescuer" }, 9), true);
  assert.equal(db.calls.length, 0);
});

test("a citizen with no family link and no shared rescue request is refused", async () => {
  const db = fakeDb(false);
  assert.equal(await canViewLiveLocation(db, { id: 5, role: "citizen" }, 9), false);
  assert.deepEqual(db.calls[0].params, [5, 9]);
});

test("a citizen is allowed when the database reports a family link or shared request", async () => {
  assert.equal(await canViewLiveLocation(fakeDb(true), { id: 5, role: "citizen" }, 9), true);
});

test("a missing or malformed requester is refused", async () => {
  const db = fakeDb(true);
  assert.equal(await canViewLiveLocation(db, undefined, 9), false);
  assert.equal(await canViewLiveLocation(db, { id: "5", role: "citizen" }, 9), false);
});
