local cjson = require("cjson.safe")
local check = require("tests.support.check")
local event_protocol = require("http.event_protocol")

describe("event_protocol", function()
   it("extracts bearer tokens case-insensitively and ignores invalid headers", function()
      check.equal(event_protocol.bearer_token("Bearer tok-123"), "tok-123", "standard bearer")
      check.equal(event_protocol.bearer_token("bearer   tok-456  "), "tok-456", "lowercase trimmed")
      check.absent(event_protocol.bearer_token("Basic abc"), "wrong scheme")
      check.absent(event_protocol.bearer_token("Bearer   "), "empty token")
      check.absent(event_protocol.bearer_token(nil), "nil header")
   end)

   it("formats RFC 9562 UUIDv4 strings from 32 hex chars", function()
      local id = event_protocol.uuid_from_hex("0123456789abcdef0123456789abcdef")
      check.equal(id, "01234567-89ab-4def-8123-456789abcdef", "formatted v4 variant")
      check.absent(event_protocol.uuid_from_hex("short"), "rejects short hex")
      check.truthy(event_protocol.is_uuid(id), "valid uuid")
      check.falsy(event_protocol.is_uuid("ORD-123"), "order number is not uuid")
   end)

   it("maps HTTP base URLs to WebSocket URLs and formats Redis channels", function()
      check.equal(
         event_protocol.ws_url("http://kinetix:8000/", "/ws/v1/events"),
         "ws://kinetix:8000/ws/v1/events",
         "ws"
      )
      check.equal(
         event_protocol.ws_url("https://api.kinetix.id", "/ws/v1/events"),
         "wss://api.kinetix.id/ws/v1/events",
         "wss"
      )
      check.equal(event_protocol.subscription_channel("ORD-99"), "matching:position:ORD-99", "channel")
   end)

   it("validates incoming frames and rejects malformed payloads or unsupported schema versions", function()
      local good = event_protocol.parse_frame(
         '{"event":"subscription.subscribe","requestId":"req-1","schemaVersion":1,"data":{"orderId":"o1"}}'
      )
      check.truthy(good.ok, "valid frame")
      check.equal(good.event, "subscription.subscribe", "event name")
      check.equal(good.request_id, "req-1", "requestId")
      check.equal(good.data["orderId"], "o1", "data field")

      local bad_ver = event_protocol.parse_frame('{"event":"system.ping","requestId":"req-2","schemaVersion":2}')
      check.falsy(bad_ver.ok, "unsupported schema version rejected")
      check.equal(bad_ver.code, "UNSUPPORTED_SCHEMA_VERSION", "code")
      check.equal(bad_ver.request_id, "req-2", "keeps requestId")

      local bad_json = event_protocol.parse_frame("{not-json")
      check.falsy(bad_json.ok, "invalid json rejected")
      check.equal(bad_json.code, "INVALID_JSON", "invalid json code")
   end)

   it("encodes camelCase ack, pong, and error envelopes", function()
      local ack = cjson.decode(event_protocol.ack_json("req-9", { accepted = true }, "evt-9", "2026-11-16T00:00:00Z"))
      local ack_doc = ack as cjson.Document
      check.equal(ack_doc["event"], "command.ack", "ack event")
      check.equal(ack_doc["eventId"], "evt-9", "ack eventId")
      check.equal(ack_doc["requestId"], "req-9", "ack requestId")
      check.equal(ack_doc["schemaVersion"], 1, "schemaVersion")

      local pong = cjson.decode(event_protocol.pong_json("req-10", "evt-10", "2026-11-16T00:00:00Z"))
      check.equal((pong as cjson.Document)["event"], "system.pong", "pong event")

      local detail = event_protocol.error_detail("forbidden")
      local err = cjson.decode(event_protocol.error_json("req-11", detail, "evt-11", "2026-11-16T00:00:00Z"))
      local err_doc = err as cjson.Document
      check.equal(err_doc["event"], "command.error", "error event")
      check.equal((err_doc["error"] as cjson.Object)["code"], "FORBIDDEN", "error code")
   end)

   it("restricts upstream matching commands to courier roles only", function()
      check.truthy(event_protocol.can_send_upstream("courier", "courier.location.ping"), "courier ping allowed")
      check.truthy(event_protocol.can_send_upstream("driver", "matching.job.delivered"), "driver delivered allowed")
      check.falsy(event_protocol.can_send_upstream("seller", "courier.location.ping"), "seller ping refused")
      check.falsy(event_protocol.can_send_upstream("customer", "matching.job.pickup"), "customer pickup refused")
      check.falsy(event_protocol.can_send_upstream("admin", "courier.duty.set"), "admin courier duty refused")
      check.falsy(event_protocol.can_send_upstream("courier", "unknown.command"), "unknown command refused")
   end)

   it("coalesces only courier.location.updated frames and forwards lifecycle updates immediately", function()
      check.truthy(
         event_protocol.is_coalescable_event('{"event":"courier.location.updated","orderId":"ORD-1","data":{}}'),
         "position updates coalesce"
      )
      check.falsy(
         event_protocol.is_coalescable_event(
            '{"event":"order.status.updated","orderId":"ORD-1","data":{"status":"picked_up"}}'
         ),
         "order status updates must never be overwritten"
      )
      check.falsy(event_protocol.is_coalescable_event("{broken"), "malformed payload is not coalesced")
      check.falsy(event_protocol.is_coalescable_event(""), "empty payload is not coalesced")
   end)

   it("parses upstream WebSocket upgrade status lines and maps refusal codes", function()
      check.equal(
         event_protocol.upstream_upgrade_status("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket"),
         101,
         "101 switching protocols"
      )
      check.equal(
         event_protocol.upstream_upgrade_status("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json"),
         403,
         "403 forbidden"
      )
      check.equal(event_protocol.upstream_upgrade_status("HTTP/1.1 401 Unauthorized\r\n"), 401, "401 unauthorized")
      check.equal(event_protocol.upstream_upgrade_status("HTTP/1.1 503 Service Unavailable"), 503, "503 unavailable")
      check.absent(event_protocol.upstream_upgrade_status(""), "empty header")
      check.absent(event_protocol.upstream_upgrade_status(nil), "nil header")
      check.absent(event_protocol.upstream_upgrade_status("not http"), "malformed status line")

      check.equal(event_protocol.upstream_refusal_code(401), "SESSION_ENDED", "401 maps to SESSION_ENDED")
      check.equal(event_protocol.upstream_refusal_code(403), "FORBIDDEN", "403 maps to FORBIDDEN")
      check.equal(event_protocol.upstream_refusal_code(429), "TOO_MANY_REQUESTS", "429 maps to TOO_MANY_REQUESTS")
      check.equal(event_protocol.upstream_refusal_code(503), "API_UNAVAILABLE", "503 maps to API_UNAVAILABLE")
      check.equal(event_protocol.upstream_refusal_code(nil), "API_UNAVAILABLE", "nil maps to API_UNAVAILABLE")
   end)
end)
