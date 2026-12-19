const express = require("express");
const pool = require("../db");
const { upload, uploadToCloudinary } = require("../utils/upload");
const { authMiddleware, requireAdmin, requireRoles } = require("../middleware/auth");
const { idParam, validateSosPayload } = require("../middleware/validate");
const { getLiveLocations } = require("../redisClient");
const { createNotification } = require("../utils/notifications");
const dispatch = require("../services/dispatch");

const router = express.Router();

// Reject non-numeric ids with 400 before any handler or query runs.
router.param("id", idParam);

// ── Lớp chót cho toạ độ: không bao giờ để marker trống ──
//
// Thứ tự ưu tiên khi vẽ bản đồ tracking, từ đáng tin nhất xuống:
//   1. Redis  — vị trí live (TTL 60s), do enrichWithLiveLocations phủ lên sau.
//   2. Cột trên rescue_requests — GPS bắt lúc gửi SOS (enableHighAccuracy) và
//      lúc giao ca / nhận ca.
//   3. user_locations — vị trí cuối cùng biết được của người đó.
//
// (3) chỉ được dùng khi (2) rỗng, KHÔNG bao giờ đè lên (2): bảng này cũng nhận
// cả fix thô lúc đăng nhập (sai số hàng km), từng kéo marker nạn nhân đi vài km.
// Nhưng thà một vị trí cũ còn hơn bản đồ trống, nên nó vẫn đứng ở lớp cuối.
const LAST_KNOWN_FALLBACK = `
              COALESCE(r.latitude,  cloc.latitude)  AS latitude,
              COALESCE(r.longitude, cloc.longitude) AS longitude,
              COALESCE(r.rescuer_latitude,  rloc.latitude)  AS rescuer_latitude,
              COALESCE(r.rescuer_longitude, rloc.longitude) AS rescuer_longitude`;

const LAST_KNOWN_JOINS = `
       LEFT JOIN user_locations cloc ON cloc.user_id = r.user_id
       LEFT JOIN user_locations rloc ON rloc.user_id = r.assigned_to`;

// ── Helper: overlay live Redis positions onto active requests ──
// PostgreSQL user_locations only holds first/last positions, so continuous
// movement during a session lives in Redis. Override victim (user_id) and
// rescuer (assigned_to) coords for pending/in_progress requests.
async function enrichWithLiveLocations(rows) {
  // 'assigned' counts as active: auto-dispatch parks a request there until the
  // rescuer confirms, and that window is exactly when the map needs their position.
  const active = rows.filter(
    (r) =>
      r.status === "pending" ||
      r.status === "assigned" ||
      r.status === "in_progress"
  );
  if (active.length === 0) return rows;

  const ids = new Set();
  active.forEach((r) => {
    if (r.user_id) ids.add(r.user_id);
    if (r.assigned_to) ids.add(r.assigned_to);
  });

  const live = await getLiveLocations(Array.from(ids));
  if (live.size === 0) return rows;

  for (const r of active) {
    const victim = live.get(r.user_id);
    if (victim) {
      r.latitude = victim.lat;
      r.longitude = victim.lng;
    }
    const rescuer = r.assigned_to ? live.get(r.assigned_to) : null;
    if (rescuer) {
      r.rescuer_latitude = rescuer.lat;
      r.rescuer_longitude = rescuer.lng;
    }
  }
  return rows;
}

// ── Helper: broadcast to a tracking room ──
function broadcastToRoom(req, requestId, message) {
  const trackingRooms = req.app.get("trackingRooms");
  if (!trackingRooms || !trackingRooms.has(requestId)) return;

  const payload = JSON.stringify(message);
  const room = trackingRooms.get(requestId);
  room.forEach((client) => {
    if (client.readyState === 1) {
      client.send(payload);
    }
  });
}

// ── Helper: log a status change to rescue_request_logs ──
async function logStatusChange(requestId, changedBy, oldStatus, newStatus, note = "") {
  try {
    await pool.query(
      `INSERT INTO rescue_request_logs (request_id, changed_by, old_status, new_status, note)
       VALUES ($1, $2, $3, $4, $5)`,
      [requestId, changedBy, oldStatus, newStatus, note]
    );
  } catch (err) {
    console.error("[SOS] Failed to log status change:", err.message);
  }
}

/**
 * POST /api/sos
 * Create a new SOS request (Citizen) — with GPS + image uploads
 * Accepts: multipart/form-data with fields + files
 */
router.post("/", authMiddleware, requireRoles(["citizen"]), upload.array("images", 5), async (req, res) => {
  try {
    const checked = validateSosPayload(req.body);
    if (!checked.ok) {
      return res.status(400).json({ success: false, message: checked.message });
    }
    const { location, description, urgency, latitude, longitude } = checked.value;

    // Upload images to Cloudinary (if any)
    let imageUrls = [];
    if (req.files && req.files.length > 0) {
      const uploadPromises = req.files.map((file) =>
        uploadToCloudinary(file.buffer)
      );
      imageUrls = await Promise.all(uploadPromises);
      console.log(`[SOS] Uploaded ${imageUrls.length} images to Cloudinary`);
    }

    const result = await pool.query(
      `INSERT INTO rescue_requests (user_id, location, description, urgency, images, latitude, longitude)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING *`,
      [
        req.user.id,
        location,
        description,
        urgency,
        imageUrls,
        latitude,
        longitude,
      ]
    );

    const newRequest = result.rows[0];

    // Log the creation
    await logStatusChange(newRequest.id, req.user.id, null, "pending");

    // Điều phối tự động — FIRE-AND-FORGET, cố ý không await.
    // Nạn nhân đang trong lũ: response phải trả về ngay, việc quét rescuer và
    // gửi lời mời chạy nền. Mọi lỗi ở đây được service tự nuốt và log.
    dispatch.start(newRequest.id).catch((e) =>
      console.error("[SOS] auto-dispatch error:", e.message)
    );

    return res.status(201).json({ success: true, data: newRequest });
  } catch (err) {
    console.error("Create SOS error:", err);
    return res.status(500).json({ success: false, message: "Lỗi server" });
  }
});

/**
 * GET /api/sos/my
 * Get requests by current user (Citizen view)
 */
router.get("/my", authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT r.*,
              ${LAST_KNOWN_FALLBACK},
              u.display_name   AS user_name,
              u.phone_number   AS user_phone,
              a.display_name   AS assigned_name,
              g.name           AS assigned_group_name,
              c.display_name   AS last_cancelled_by_name
       FROM rescue_requests r
       LEFT JOIN users u          ON r.user_id = u.id
       LEFT JOIN users a          ON r.assigned_to = a.id
       LEFT JOIN rescue_groups g  ON r.assigned_group_id = g.id
       LEFT JOIN users c          ON r.last_cancelled_by = c.id
       ${LAST_KNOWN_JOINS}
       WHERE r.user_id = $1
       ORDER BY r.created_at DESC`,
      [req.user.id]
    );

    const data = await enrichWithLiveLocations(result.rows);
    return res.json({ success: true, data });
  } catch (err) {
    console.error("Get my requests error:", err);
    return res.status(500).json({ success: false, message: "Lỗi server" });
  }
});

/**
 * GET /api/sos/all
 * Get all requests (Rescuer / Admin)
 * Uses JOINs to resolve names instead of denormalized columns
 */
router.get("/all", authMiddleware, requireRoles(["citizen", "rescuer", "admin"]), async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT r.*,
              ${LAST_KNOWN_FALLBACK},
              -- Citizen info (via JOIN)
              u.display_name   AS user_name,
              u.phone_number   AS user_phone,
              u.gender         AS user_gender,
              u.date_of_birth  AS user_date_of_birth,
              COALESCE(cloc.address, u.address) AS user_address,
              CASE
                WHEN u.date_of_birth IS NULL THEN NULL
                ELSE DATE_PART('year', AGE(CURRENT_DATE, u.date_of_birth))::int
              END AS user_age,
              -- Assigned rescuer name (via JOIN)
              a.display_name   AS assigned_name,
              -- Assigned group name (via JOIN)
              g.name           AS assigned_group_name,
              -- Last canceller name (via JOIN)
              c.display_name   AS last_cancelled_by_name
       FROM rescue_requests r
       LEFT JOIN users u          ON r.user_id = u.id
       LEFT JOIN users a          ON r.assigned_to = a.id
       LEFT JOIN rescue_groups g  ON r.assigned_group_id = g.id
       LEFT JOIN users c          ON r.last_cancelled_by = c.id
       ${LAST_KNOWN_JOINS}
       ORDER BY r.created_at DESC`
    );

    const data = await enrichWithLiveLocations(result.rows);
    return res.json({ success: true, data });
  } catch (err) {
    console.error("Get all requests error:", err);
    return res.status(500).json({ success: false, message: "Lỗi server" });
  }
});

/**
 * GET /api/sos/team
 * Get all requests assigned to the rescuer's active group.
 * All members of the same group see the same data.
 * Returns { success, data: [...requests], group: { id, name } | null }
 */
router.get("/team", authMiddleware, requireRoles(["rescuer"]), async (req, res) => {
  try {
    // 1. Find the user's active group
    const groupRes = await pool.query(
      `SELECT g.id, g.name
       FROM rescue_group_members m
       INNER JOIN rescue_groups g ON g.id = m.group_id
       WHERE m.user_id = $1
         AND m.join_status = 'active'
         AND g.status = 'active'
       ORDER BY m.joined_at DESC
       LIMIT 1`,
      [req.user.id]
    );

    if (groupRes.rows.length === 0) {
      return res.json({ success: true, data: [], group: null });
    }

    const group = groupRes.rows[0];

    // 2. Fetch all requests assigned to this group
    const result = await pool.query(
      `SELECT r.*,
              ${LAST_KNOWN_FALLBACK},
              u.display_name   AS user_name,
              u.phone_number   AS user_phone,
              u.gender         AS user_gender,
              u.date_of_birth  AS user_date_of_birth,
              COALESCE(cloc.address, u.address) AS user_address,
              CASE
                WHEN u.date_of_birth IS NULL THEN NULL
                ELSE DATE_PART('year', AGE(CURRENT_DATE, u.date_of_birth))::int
              END AS user_age,
              a.display_name   AS assigned_name,
              g.name           AS assigned_group_name,
              c.display_name   AS last_cancelled_by_name
       FROM rescue_requests r
       LEFT JOIN users u          ON r.user_id = u.id
       LEFT JOIN users a          ON r.assigned_to = a.id
       LEFT JOIN rescue_groups g  ON r.assigned_group_id = g.id
       LEFT JOIN users c          ON r.last_cancelled_by = c.id
       ${LAST_KNOWN_JOINS}
       WHERE r.assigned_group_id = $1
       ORDER BY r.created_at DESC`,
      [group.id]
    );

    const data = await enrichWithLiveLocations(result.rows);
    return res.json({ success: true, data, group });
  } catch (err) {
    console.error("Get team requests error:", err);
    return res.status(500).json({ success: false, message: "Lỗi server" });
  }
});

/**
 * GET /api/sos/stats
 * Status count summary
 */
router.get("/stats", authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT status, COUNT(*)::int as count FROM rescue_requests GROUP BY status`
    );

    const stats = { pending: 0, in_progress: 0, resolved: 0, total: 0 };
    result.rows.forEach((row) => {
      stats[row.status] = row.count;
      stats.total += row.count;
    });

    return res.json({ success: true, data: stats });
  } catch (err) {
    console.error("Get stats error:", err);
    return res.status(500).json({ success: false, message: "Lỗi server" });
  }
});

/**
 * PUT /api/sos/:id/assign
 * Admin assigns a pending request to a rescue GROUP.
 * The group's leader is set as the assigned_to for tracking compatibility.
 */
router.put("/:id/assign", authMiddleware, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { groupId } = req.body;

    if (!groupId) {
      return res.status(400).json({ success: false, message: "Thiếu groupId (ID nhóm cứu hộ)" });
    }

    // Look up the group and find its leader
    const groupRes = await pool.query(
      `SELECT g.id, g.name, m.user_id AS leader_id, u.display_name AS leader_name
       FROM rescue_groups g
       INNER JOIN rescue_group_members m ON m.group_id = g.id
       INNER JOIN users u ON u.id = m.user_id
       WHERE g.id = $1
         AND g.status = 'active'
         AND m.member_role = 'leader'
         AND m.join_status = 'active'
       LIMIT 1`,
      [groupId]
    );

    if (groupRes.rows.length === 0) {
      return res.status(404).json({ success: false, message: "Không tìm thấy nhóm cứu hộ hoặc nhóm không có leader" });
    }

    const group = groupRes.rows[0];

    const result = await pool.query(
      `UPDATE rescue_requests
       SET status = 'assigned',
           assigned_to = $1,
           assigned_group_id = $2,
           accepted_mode = 'group',
           assigned_at = NOW()
       WHERE id = $3 AND status = 'pending'
       RETURNING *`,
      [group.leader_id, group.id, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ success: false, message: "Request không tồn tại hoặc không còn ở trạng thái pending" });
    }

    await logStatusChange(parseInt(id), req.user.id, "pending", "assigned");

    // Admin đã giành quyền điều phối → auto-dispatch rút lui hẳn khỏi request
    // này (dispatch_status='manual') và huỷ mọi lời mời đang treo.
    dispatch.markManual(parseInt(id, 10)).catch(() => {});

    return res.json({ success: true, data: result.rows[0] });
  } catch (err) {
    console.error("Assign SOS error:", err);
    return res.status(500).json({ success: false, message: "Lỗi server" });
  }
});

/**
 * PUT /api/sos/:id/accept
 * Rescuer accepts a request (TEAM-ONLY mode):
 * - pending (unassigned) → in_progress
 * - assigned (to this rescuer's group) → in_progress
 * Requires: rescuer must be leader or co_leader of an active rescue group.
 */
router.put("/:id/accept", authMiddleware, requireRoles(["rescuer"]), async (req, res) => {
  try {
    const { id } = req.params;
    const { latitude, longitude } = req.body;

    // ── Guard: chỉ cần thuộc một đội cứu hộ đang hoạt động ──
    // Từ khi có auto-dispatch, nhiệm vụ được giao cho CÁ NHÂN rescuer chứ không
    // còn chỉ leader/co_leader — mọi thành viên đội đều nhận được. Ràng buộc
    // "phải có đội" thì vẫn giữ, để nhiệm vụ luôn gắn với một assigned_group_id.
    const teamRoleRes = await pool.query(
      `SELECT m.member_role
       FROM rescue_group_members m
       INNER JOIN rescue_groups g ON g.id = m.group_id
       WHERE m.user_id = $1
         AND m.join_status = 'active'
         AND g.status = 'active'
       LIMIT 1`,
      [req.user.id]
    );

    if (!teamRoleRes.rows[0]?.member_role) {
      return res.status(403).json({
        success: false,
        code: "NO_TEAM",
        message: "Bạn cần tham gia một nhóm cứu hộ trước khi nhận nhiệm vụ.",
      });
    }

    // ── Always resolve the rescuer's active group (team-only mode) ──
    const groupRes = await pool.query(
      `SELECT g.id, g.name
       FROM rescue_group_members m
       INNER JOIN rescue_groups g ON g.id = m.group_id
       WHERE m.user_id = $1
         AND m.join_status = 'active'
         AND g.status = 'active'
       ORDER BY m.joined_at DESC
       LIMIT 1`,
      [req.user.id]
    );

    if (groupRes.rows.length === 0) {
      return res.status(400).json({
        success: false,
        code: "NO_TEAM",
        message: "Bạn chưa thuộc nhóm cứu hộ nào.",
      });
    }

    const assignedGroupId = groupRes.rows[0].id;

    const result = await pool.query(
      `UPDATE rescue_requests
       SET status = 'in_progress',
           assigned_to = $1,
           assigned_group_id = $2,
           accepted_mode = 'group',
           -- Giữ lại toạ độ auto-dispatch đã ghi khi giao ca: GPS lúc bấm "Nhận"
           -- chỉ là best-effort (timeout 3s) và rất hay trả null, ghi đè thẳng
           -- sẽ xoá mất vị trí tốt → bản đồ mất hẳn marker rescuer.
           rescuer_latitude = COALESCE($3::double precision, rescuer_latitude),
           rescuer_longitude = COALESCE($4::double precision, rescuer_longitude),
           assigned_at = COALESCE(assigned_at, NOW())
       WHERE id = $5
         AND (
           (status = 'pending' AND (assigned_to IS NULL OR assigned_to = $1))
           OR
           (status = 'assigned' AND (assigned_to = $1 OR assigned_group_id = $2))
         )
       RETURNING *`,
      [
        req.user.id,
        assignedGroupId,
        latitude || null,
        longitude || null,
        id,
      ]
    );

    if (result.rows.length === 0) {
      return res.status(403).json({ success: false, message: "Request không tồn tại, đã được nhận, hoặc đã được assign cho rescuer/nhóm khác." });
    }

    const request = result.rows[0];

    await logStatusChange(parseInt(id), req.user.id, "pending", "in_progress");

    // Nếu chính người được hệ thống giao vừa bấm bắt đầu, giữ nguyên phân công
    // ('auto_assigned') — watchdog tự bỏ qua vì request đã sang 'in_progress'.
    // Chỉ thu hồi khi một rescuer KHÁC giành lấy ca này.
    dispatch
      .closeAssignment(parseInt(id, 10), "superseded", "taken_by_other", {
        exceptRescuerId: req.user.id,
      })
      .catch(() => {});

    // Fetch rescuer name for broadcast
    const userResult = await pool.query("SELECT display_name FROM users WHERE id = $1", [req.user.id]);
    const rescuerName = userResult.rows[0]?.display_name || "Rescuer";

    // Broadcast tracking_started to the tracking room
    broadcastToRoom(req, parseInt(id), {
      type: "tracking_started",
      requestId: parseInt(id),
      rescuerId: req.user.id,
      rescuerName: rescuerName,
      rescuerLatitude: latitude,
      rescuerLongitude: longitude,
      citizenLatitude: request.latitude,
      citizenLongitude: request.longitude,
    });

    // Thông báo cho citizen chủ request rằng đã có cứu hộ nhận (in-app + email)
    pool
      .query(`SELECT email, display_name FROM users WHERE id = $1`, [request.user_id])
      .then(({ rows }) => {
        const owner = rows[0];
        if (!owner) return;
        return createNotification({
          userId: request.user_id,
          type: "sos_accepted",
          title: "Đội cứu hộ đang đến!",
          body: `${rescuerName} đã nhận yêu cầu cứu hộ của bạn và đang trên đường tới.`,
          metadata: { requestId: parseInt(id), rescuerId: req.user.id },
          email: owner.email
            ? {
                to: owner.email,
                displayName: owner.display_name,
                heading: "Đội cứu hộ đã nhận yêu cầu của bạn",
                message: `<strong>${rescuerName}</strong> đã nhận yêu cầu cứu hộ của bạn và đang trên đường tới. Hãy giữ liên lạc và theo dõi trên AquaGuard.`,
              }
            : null,
        });
      })
      .catch((e) => console.error("SOS accepted notification error:", e));

    return res.json({ success: true, data: request });
  } catch (err) {
    console.error("Accept SOS error:", err);
    return res.status(500).json({ success: false, message: "Lỗi server" });
  }
});

/**
 * PUT /api/sos/:id/cancel
 * Rescuer releases an in_progress case back to pending
 */
router.put("/:id/cancel", authMiddleware, requireRoles(["rescuer"]), async (req, res) => {
  try {
    const { id } = req.params;

    const result = await pool.query(
      `UPDATE rescue_requests
       SET status = 'pending',
           assigned_to = NULL,
           assigned_group_id = NULL,
           accepted_mode = 'individual',
           rescuer_latitude = NULL,
           rescuer_longitude = NULL,
           last_cancelled_by = $1,
           last_cancelled_at = NOW(),
           assigned_at = NULL
       WHERE id = $2
         AND assigned_to = $1
         AND status = 'in_progress'
       RETURNING *`,
      [req.user.id, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Không thể huỷ request này (không phải mission của bạn hoặc request không ở trạng thái in progress)",
      });
    }

    await logStatusChange(parseInt(id), req.user.id, "in_progress", "pending", "Rescuer cancelled");

    broadcastToRoom(req, parseInt(id, 10), {
      type: "tracking_cancelled",
      requestId: parseInt(id, 10),
    });

    // Rescuer chủ động bỏ ca → đánh dấu 'released'. Đây là dữ liệu nuôi tiêu
    // chí "độ tin cậy" khi chấm điểm: ai hay bỏ ca sẽ bị hạ điểm ở lần giao sau.
    // Rồi giao lại ngay cho người kế — họ không bị giao lại chính ca này
    // (findCandidates loại người đã từng được giao), và dispatch_attempts giữ
    // nguyên nên không thể lặp vô hạn.
    dispatch
      .closeAssignment(parseInt(id, 10), "released", "rescuer_cancelled")
      .then(() => dispatch.assignBest(parseInt(id, 10)))
      .catch(() => {});

    return res.json({ success: true, data: result.rows[0] });
  } catch (err) {
    console.error("Cancel SOS error:", err);
    return res.status(500).json({ success: false, message: "Lỗi server" });
  }
});

/**
 * PUT /api/sos/:id/complete
 * Rescuer or Admin completes a request (in_progress → resolved)
 */
router.put("/:id/complete", authMiddleware, async (req, res) => {
  try {
    const { id } = req.params;
    const isAdmin = req.user?.role === "admin";
    const isRescuer = req.user?.role === "rescuer";
    if (!isAdmin && !isRescuer) {
      return res.status(403).json({ success: false, message: "Không có quyền hoàn thành request" });
    }

    const result = isAdmin
      ? await pool.query(
        `UPDATE rescue_requests
         SET status = 'resolved', resolved_at = NOW()
         WHERE id = $1 AND status = 'in_progress'
         RETURNING *`,
        [id]
      )
      : await pool.query(
        `UPDATE rescue_requests
         SET status = 'resolved', resolved_at = NOW()
         WHERE id = $1 AND assigned_to = $2 AND status = 'in_progress'
         RETURNING *`,
        [id, req.user.id]
      );

    if (result.rows.length === 0) {
      return res.status(404).json({ success: false, message: "Không thể hoàn thành request này (không phải mission của bạn hoặc đã hoàn thành)" });
    }

    await logStatusChange(parseInt(id), req.user.id, "in_progress", "resolved");

    // Đóng sổ phân công: 'completed' KHÔNG bị tính vào tỉ lệ bỏ ca.
    dispatch.closeAssignment(parseInt(id, 10), "completed", "resolved").catch(() => {});

    // Broadcast tracking_ended to the tracking room
    broadcastToRoom(req, parseInt(id), {
      type: "tracking_ended",
      requestId: parseInt(id),
    });

    // Thông báo cho citizen chủ request rằng đã cứu hộ xong (in-app + email)
    const resolvedReq = result.rows[0];
    pool
      .query(`SELECT email, display_name FROM users WHERE id = $1`, [resolvedReq.user_id])
      .then(({ rows }) => {
        const owner = rows[0];
        if (!owner) return;
        return createNotification({
          userId: resolvedReq.user_id,
          type: "sos_resolved",
          title: "Yêu cầu cứu hộ đã hoàn tất",
          body: "Yêu cầu cứu hộ của bạn đã được xử lý xong. Chúc bạn an toàn!",
          metadata: { requestId: parseInt(id) },
          email: owner.email
            ? {
                to: owner.email,
                displayName: owner.display_name,
                heading: "Yêu cầu cứu hộ của bạn đã hoàn tất",
                message: "Yêu cầu cứu hộ của bạn đã được xử lý xong. Nếu bạn vẫn cần hỗ trợ, hãy gửi yêu cầu mới trên AquaGuard. Chúc bạn an toàn!",
              }
            : null,
        });
      })
      .catch((e) => console.error("SOS resolved notification error:", e));

    // Thông báo cho người thân (family đã accepted) rằng người đó đã được cứu an toàn
    // (in-app + email, fire-and-forget — không chặn response)
    pool
      .query(
        `SELECT u.id, u.email, u.display_name,
                (SELECT display_name FROM users WHERE id = $1) AS owner_name
         FROM family_connections fc
         JOIN users u ON u.id = CASE
           WHEN fc.requester_id = $1 THEN fc.receiver_id
           ELSE fc.requester_id
         END
         WHERE (fc.requester_id = $1 OR fc.receiver_id = $1)
           AND fc.status = 'accepted'`,
        [resolvedReq.user_id]
      )
      .then(({ rows }) => {
        for (const member of rows) {
          const ownerName = rows[0]?.owner_name || "Người thân";
          createNotification({
            userId: member.id,
            type: "family_sos_resolved",
            title: "Người thân đã được cứu hộ an toàn",
            body: `${ownerName} đã được đội cứu hộ hỗ trợ thành công và hiện đã an toàn.`,
            metadata: { requestId: parseInt(id), ownerId: resolvedReq.user_id },
            email: member.email
              ? {
                  to: member.email,
                  displayName: member.display_name,
                  heading: "Người thân của bạn đã được cứu hộ an toàn",
                  message: `<strong>${ownerName}</strong> đã được đội cứu hộ hỗ trợ thành công và hiện đã an toàn. Bạn có thể yên tâm. Hãy mở AquaGuard để xem chi tiết.`,
                }
              : null,
          }).catch(() => {});
        }
      })
      .catch((e) => console.error("Family SOS resolved notification error:", e));

    return res.json({ success: true, data: resolvedReq });
  } catch (err) {
    console.error("Complete SOS error:", err);
    return res.status(500).json({ success: false, message: "Lỗi server" });
  }
});

module.exports = router;
