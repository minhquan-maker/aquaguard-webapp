/**
 * Request validation helpers.
 *
 * Goal: a malformed request is answered with HTTP 400 and the same JSON shape
 * ({ success: false, message }) everywhere, instead of reaching the database
 * and coming back as a generic 500.
 */

const URGENCY_LEVELS = ["low", "medium", "high", "critical"];
const LOCATION_MAX = 500;
const DESCRIPTION_MAX = 2000;

/** Parse a positive integer id from a route parameter. Returns null if invalid. */
function parsePositiveInt(value) {
  if (typeof value !== "string" && typeof value !== "number") return null;
  const text = String(value).trim();
  if (!/^[0-9]+$/.test(text)) return null;
  const n = Number(text);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

/**
 * Use with router.param("id", idParam): rejects non-numeric or non-positive ids
 * with 400 before any handler (or database query) runs.
 */
function idParam(req, res, next, value) {
  if (parsePositiveInt(value) === null) {
    return res.status(400).json({ success: false, message: "Invalid id." });
  }
  next();
}

/** Parse a latitude/longitude pair. Both must be present and in range. */
function parseCoordinates(lat, lng) {
  if (lat === undefined || lat === null || lat === "" || lng === undefined || lng === null || lng === "") {
    return null;
  }
  const latitude = Number(lat);
  const longitude = Number(lng);
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) return null;
  if (latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180) return null;
  return { latitude, longitude };
}

function isBlank(value) {
  return value === undefined || value === null || value === "";
}

/**
 * Validate the body of POST /api/sos.
 * Returns { ok: true, value } or { ok: false, message }.
 */
function validateSosPayload(body = {}) {
  const location = typeof body.location === "string" ? body.location.trim() : "";
  const description = typeof body.description === "string" ? body.description.trim() : "";

  if (!location || !description) {
    return { ok: false, message: "Vị trí và mô tả là bắt buộc" };
  }
  if (location.length > LOCATION_MAX) {
    return { ok: false, message: `Vị trí tối đa ${LOCATION_MAX} ký tự` };
  }
  if (description.length > DESCRIPTION_MAX) {
    return { ok: false, message: `Mô tả tối đa ${DESCRIPTION_MAX} ký tự` };
  }

  const urgency = isBlank(body.urgency) ? "medium" : body.urgency;
  if (!URGENCY_LEVELS.includes(urgency)) {
    return { ok: false, message: "Mức độ khẩn cấp không hợp lệ" };
  }

  let latitude = null;
  let longitude = null;
  const hasLat = !isBlank(body.latitude);
  const hasLng = !isBlank(body.longitude);
  if (hasLat || hasLng) {
    const coords = parseCoordinates(body.latitude, body.longitude);
    if (!coords) {
      return { ok: false, message: "Toạ độ không hợp lệ" };
    }
    ({ latitude, longitude } = coords);
  }

  return { ok: true, value: { location, description, urgency, latitude, longitude } };
}

module.exports = {
  URGENCY_LEVELS,
  parsePositiveInt,
  idParam,
  parseCoordinates,
  validateSosPayload,
};
