/**
 * Who may read another user's live location?
 *
 * Allowed:
 *  - the user themself and admins
 *  - rescuers (they already see SOS coordinates for dispatch)
 *  - accepted family connections
 *  - the citizen and the rescuer assigned to the same rescue request
 * Everyone else (for example another citizen) is refused.
 *
 * `db` is anything with a pg-style `query(text, params)` so it can be faked in tests.
 */
async function canViewLiveLocation(db, requester, targetId) {
  if (!requester || !Number.isInteger(requester.id)) return false;
  if (requester.id === targetId) return true;
  if (requester.role === "admin" || requester.role === "rescuer") return true;

  const { rows } = await db.query(
    `SELECT (
        EXISTS (
          SELECT 1 FROM family_connections
          WHERE status = 'accepted'
            AND ((requester_id = $1 AND receiver_id = $2)
              OR (requester_id = $2 AND receiver_id = $1))
        )
        OR EXISTS (
          SELECT 1 FROM rescue_requests
          WHERE (user_id = $1 AND assigned_to = $2)
             OR (user_id = $2 AND assigned_to = $1)
        )
      ) AS allowed`,
    [requester.id, targetId]
  );
  return rows[0]?.allowed === true;
}

module.exports = { canViewLiveLocation };
