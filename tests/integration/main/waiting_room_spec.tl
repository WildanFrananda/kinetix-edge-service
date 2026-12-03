local cjson = require("cjson.safe")
local check = require("tests.support.check")
local client = require("tests.support.client")
local digest = require("adapters.digest")
local fake = require("tests.support.fake")
local flows = require("tests.support.flows")
local redis_admin = require("tests.support.redis_admin")

local function encode_b64url(text: string): string
   local encoded = ngx.encode_base64(text, true)
   return (string.gsub(string.gsub(encoded, "+", "-"), "/", "_"))
end

local function buyer_bearer(sub: string): string
   local header = encode_b64url('{"alg":"RS256","typ":"JWT"}')
   local encoded_payload = cjson.encode({
      sub = sub,
      role = "customer",
      token_use = "access",
      aud = "kinetix",
   })
   local payload = encode_b64url(encoded_payload)
   return header .. "." .. payload .. ".sig"
end

describe("X4 flash-sale waiting room", function()
   before_each(function()
      fake.reset()
      redis_admin.flush()
   end)

   it("restricts admin control to backoffice admin sessions with Origin CSRF", function()
      local seller_cookie = flows.session_cookie("seller-web", "seller@example.test")
      local seller_attempt = client.edge(
         "GET",
         "/bff/edge/waiting-room",
         { app = "seller-web", cookie = flows.session(seller_cookie) }
      )
      check.equal(seller_attempt.status, 404, "seller-web cannot access waiting room admin")

      local anon_attempt = client.edge("GET", "/bff/edge/waiting-room", { app = "backoffice" })
      check.equal(anon_attempt.status, 401, "unauthenticated backoffice refused")

      local admin_cookie = flows.admin_session_cookie()
      local bad_origin = client.edge(
         "PUT",
         "/bff/edge/waiting-room",
         {
            app = "backoffice",
            origin = "https://evil.example",
            cookie = flows.session(admin_cookie),
            body = '{"enabled":true}',
         }
      )
      check.equal(bad_origin.status, 403, "foreign origin refused")
      check.equal(client.text(bad_origin, "error"), "CSRF_REFUSED", "csrf code")

      redis_admin.set_field("edge:session:" .. digest.sha256_hex(admin_cookie), "role", "seller")
      local non_admin = client.edge(
         "GET",
         "/bff/edge/waiting-room",
         { app = "backoffice", cookie = flows.session(admin_cookie) }
      )
      check.equal(non_admin.status, 403, "non-admin session refused")
      check.equal(client.text(non_admin, "error"), "ROLE_REFUSED", "role code")
   end)

   it("queues overflow checkout buyers in FIFO sorted-set order, serves polling, and clears cleanly", function()
      local admin_cookie = flows.admin_session_cookie()

      local unauth_poll = client.edge(
         "GET",
         "/api/v1/edge/waiting-room",
         { host = "api.localhost:8443", omit_origin = true }
      )
      check.equal(unauth_poll.status, 401, "unauthenticated waiting room poll refused")

      local inactive_poll = client.edge(
         "GET",
         "/api/v1/edge/waiting-room",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = { ["Authorization"] = "Bearer " .. buyer_bearer("prn_wr_1") },
         }
      )
      check.equal(inactive_poll.status, 200, "inactive waiting room poll returns 200")
      check.equal(client.flag(inactive_poll, "active"), false, "inactive waiting room reports active=false")
      check.equal(client.flag(inactive_poll, "admitted"), true, "inactive waiting room admits immediately")

      local enabled = client.edge(
         "PUT",
         "/bff/edge/waiting-room",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = cjson.encode({
               enabled = true,
               ratePerMinute = 2,
               queueTtlSeconds = 300,
               admissionTtlSeconds = 120,
               ttlSeconds = 600,
               reason = "ramadan flash sale",
            }),
         }
      )
      check.equal(enabled.status, 200, "waiting room enabled")
      check.at_least(redis_admin.pttl("edge:wr:config"), 1, "waiting room config key has TTL")

      local first = client.edge(
         "POST",
         "/api/v1/orders/checkout",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. buyer_bearer("prn_wr_1"),
               ["Idempotency-Key"] = "idem-wr-1",
            },
            body = '{"addressId":1}',
         }
      )
      check.equal(first.status, 200, "first buyer admitted to checkout")
      check.at_least(redis_admin.pttl("edge:wr:pass:prn_wr_1"), 1, "admission pass key has TTL")

      local second = client.edge(
         "POST",
         "/api/v1/orders/checkout",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. buyer_bearer("prn_wr_2"),
               ["Idempotency-Key"] = "idem-wr-2",
            },
            body = '{"addressId":1}',
         }
      )
      check.equal(second.status, 200, "second buyer admitted within ratePerMinute=2")

      local third_queued = client.edge(
         "POST",
         "/api/v1/orders/checkout",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. buyer_bearer("prn_wr_3"),
               ["Idempotency-Key"] = "idem-wr-3",
            },
            body = '{"addressId":1}',
         }
      )
      check.equal(third_queued.status, 429, "third buyer queued with 429")
      check.equal(client.text(third_queued, "error"), "WAITING_ROOM_QUEUED", "waiting room error code")
      check.equal(third_queued.json["position"] as integer, 1, "third buyer at position 1")
      check.equal(third_queued.json["ahead"] as integer, 0, "zero buyers ahead")
      check.equal(third_queued.json["totalQueued"] as integer, 1, "one buyer in queue")
      check.equal(client.text(third_queued, "waitingRoomUrl"), "/api/v1/edge/waiting-room", "polling link returned")
      check.truthy(client.header(third_queued, "Retry-After") ~= nil, "Retry-After header set")

      local fourth_queued = client.edge(
         "POST",
         "/api/v1/orders/checkout",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. buyer_bearer("prn_wr_4"),
               ["Idempotency-Key"] = "idem-wr-4",
            },
            body = '{"addressId":1}',
         }
      )
      check.equal(fourth_queued.status, 429, "fourth buyer queued behind third")
      check.equal(fourth_queued.json["position"] as integer, 2, "fourth buyer at position 2")

      local poll_third = client.edge(
         "GET",
         "/api/v1/edge/waiting-room",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = { ["Authorization"] = "Bearer " .. buyer_bearer("prn_wr_3") },
         }
      )
      check.equal(poll_third.status, 200, "poll succeeds while queued")
      check.equal(client.flag(poll_third, "admitted"), false, "still waiting")
      check.equal(poll_third.json["position"] as integer, 1, "polling keeps FIFO position 1")

      local seller_cookie = flows.session_cookie("seller-web", "seller@example.test")
      local bff_poll = client.edge(
         "GET",
         "/bff/waiting-room",
         { app = "seller-web", cookie = flows.session(seller_cookie) }
      )
      check.equal(bff_poll.status, 200, "BFF waiting room poll works for session")

      local bff_checkout = client.edge(
         "POST",
         "/bff/api/v1/orders/checkout",
         {
            app = "seller-web",
            cookie = flows.session(seller_cookie),
            headers = { ["Idempotency-Key"] = "idem-wr-bff" },
            body = '{"addressId":1}',
         }
      )
      check.equal(bff_checkout.status, 429, "BFF checkout respects active waiting room")

      local put_off = client.edge(
         "PUT",
         "/bff/edge/waiting-room",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = '{"enabled":false}',
         }
      )
      check.equal(put_off.status, 200, "waiting room disabled via PUT enabled=false")
      check.equal(client.flag(put_off, "enabled"), false, "disabled state persisted")
      check.equal(#redis_admin.keys("edge:wr:config"), 0, "waiting room config cleared")

      local recovered = client.edge(
         "POST",
         "/api/v1/orders/checkout",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. buyer_bearer("prn_wr_3"),
               ["Idempotency-Key"] = "idem-wr-5",
            },
            body = '{"addressId":1}',
         }
      )
      check.equal(recovered.status, 200, "checkout proceeds once waiting room disabled")
   end)
end)
