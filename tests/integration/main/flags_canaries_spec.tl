local cjson = require("cjson.safe")
local check = require("tests.support.check")
local client = require("tests.support.client")
local digest = require("adapters.digest")
local fake = require("tests.support.fake")
local flows = require("tests.support.flows")
local redis_admin = require("tests.support.redis_admin")
local rollout = require("http.rollout")
local type Answer = require("tests.support.types.answer")

local function encode_b64url(text: string): string
   local encoded = ngx.encode_base64(text, true)
   return (string.gsub(string.gsub(encoded, "+", "-"), "/", "_"))
end

local function bearer_for(sub: string, role: string, token_use: string): string
   local header = encode_b64url('{"alg":"RS256","typ":"JWT"}')
   local encoded_payload = cjson.encode({
      sub = sub,
      role = role,
      token_use = token_use or "access",
      aud = "kinetix",
   })
   local payload = encode_b64url(encoded_payload)
   return header .. "." .. payload .. ".sig"
end

local function api_headers_from(answer: Answer): {string: string}
   local decoded = cjson.decode(answer.body)
   if not decoded is cjson.Document then
      return {}
   end

   return (decoded["headers"] as {string: string}) or {}
end

local function flag_entry(answer: Answer, name: string): cjson.Document
   local doc = answer.json
   if doc == nil then
      return {}
   end

   local raw_flags = doc["flags"]
   if not (raw_flags is cjson.Object) then
      return {}
   end

   local all_flags = raw_flags as {string: cjson.Document}
   return all_flags[name] or {}
end

local function experiment_of(answer: Answer, service: string): string
   local doc = answer.json
   if doc == nil then
      return ""
   end

   local raw_exps = doc["experiments"]
   if not (raw_exps is cjson.Object) then
      return ""
   end

   local experiments = raw_exps as cjson.Object
   local val = experiments[service]
   return val is string and val or ""
end

describe("X9 canaries, X10 remote flags, and X19 experiment hints", function()
   before_each(function()
      fake.reset()
      redis_admin.flush()
   end)

   it("restricts flag and canary admin APIs to backoffice admin sessions with Origin CSRF", function()
      local seller_cookie = flows.session_cookie("seller-web", "seller@example.test")
      local seller_flags = client.edge(
         "GET",
         "/bff/edge/flags",
         { app = "seller-web", cookie = flows.session(seller_cookie) }
      )
      check.equal(seller_flags.status, 404, "seller-web cannot access edge flag admin")

      local seller_canaries = client.edge(
         "GET",
         "/bff/edge/canaries",
         { app = "seller-web", cookie = flows.session(seller_cookie) }
      )
      check.equal(seller_canaries.status, 404, "seller-web cannot access edge canary admin")

      local anon = client.edge("GET", "/bff/edge/flags", { app = "backoffice" })
      check.equal(anon.status, 401, "unauthenticated backoffice request refused")

      local admin_cookie = flows.admin_session_cookie()
      local bad_origin = client.edge(
         "PUT",
         "/bff/edge/flags/flash_sale_ui",
         {
            app = "backoffice",
            origin = "https://evil.example",
            cookie = flows.session(admin_cookie),
            body = '{"enabled":true}',
         }
      )
      check.equal(bad_origin.status, 403, "foreign origin refused on PUT flag")
      check.equal(client.text(bad_origin, "error"), "CSRF_REFUSED", "csrf code")

      redis_admin.set_field("edge:session:" .. digest.sha256_hex(admin_cookie), "role", "seller")
      local non_admin = client.edge(
         "GET",
         "/bff/edge/canaries",
         { app = "backoffice", cookie = flows.session(admin_cookie) }
      )
      check.equal(non_admin.status, 403, "non-admin backoffice session refused")
      check.equal(client.text(non_admin, "error"), "ROLE_REFUSED", "role refused code")
   end)

   it("evaluates GET /api/v1/edge/flags per principal, app version, and role with TTLs", function()
      local admin_cookie = flows.admin_session_cookie()

      local initial_public = client.edge(
         "GET",
         "/api/v1/edge/flags",
         { host = "api.localhost:8443", omit_origin = true }
      )
      check.equal(initial_public.status, 200, "anonymous GET /api/v1/edge/flags succeeds")
      check.equal(client.text(initial_public, "principalClass"), "anonymous", "anonymous class")
      check.equal(flag_entry(initial_public, "flash_sale_ui")["enabled"], false, "default flag off")
      check.equal(experiment_of(initial_public, "order"), "control", "default order experiment control")

      local bad_token = client.edge(
         "GET",
         "/api/v1/edge/flags",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = { ["Authorization"] = "Bearer " .. bearer_for("prn_bad", "customer", "refresh") },
         }
      )
      check.equal(bad_token.status, 401, "non-access bearer rejected on /api/v1/edge/flags")
      check.equal(client.text(bad_token, "error"), "TOKEN_REQUIRED", "token required code")

      local listed = client.edge(
         "GET",
         "/bff/edge/flags",
         { app = "backoffice", cookie = flows.session(admin_cookie) }
      )
      check.equal(listed.status, 200, "admin list flags")
      check.at_least(#(listed.json["flags"] as {cjson.Object}), 6, "all known flags listed")

      local bucket = rollout.bucket("flag", "flash_sale_ui", "prn_flag_buyer_1")
      local updated = client.edge(
         "PUT",
         "/bff/edge/flags/flash_sale_ui",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = cjson.encode({
               enabled = true,
               variant = "v2",
               percentage = bucket + 1,
               principals = { "prn_flag_vip_1" },
               roles = { "buyer" },
               minAppVersion = "2.0.0",
               ttlSeconds = 600,
               reason = "ramadan flash ui",
            }),
         }
      )
      check.equal(updated.status, 200, "flag updated")
      check.excludes(client.text(updated, "updatedBy"), "admin", "actor hashed in response")

      local ttl = redis_admin.pttl("edge:flag:flash_sale_ui")
      check.at_least(ttl, 1, "flag key has positive TTL")
      check.at_most(ttl, 600000, "flag TTL bounded")

      local buyer_old_app = client.edge(
         "GET",
         "/api/v1/edge/flags",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. bearer_for("prn_flag_buyer_1", "customer", "access"),
               ["X-Kinetix-App-Version"] = "1.9.9",
            },
         }
      )
      check.equal(buyer_old_app.status, 200, "evaluated with old app")
      check.equal(flag_entry(buyer_old_app, "flash_sale_ui")["enabled"], false, "gated by minAppVersion")

      local buyer_match = client.edge(
         "GET",
         "/api/v1/edge/flags",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. bearer_for("prn_flag_buyer_1", "customer", "access"),
               ["X-Kinetix-App-Version"] = "2.1.0",
            },
         }
      )
      check.equal(flag_entry(buyer_match, "flash_sale_ui")["enabled"], true, "buyer in bucket and version matched")
      check.equal(flag_entry(buyer_match, "flash_sale_ui")["variant"], "v2", "variant returned")
      check.equal(client.text(buyer_match, "principalClass"), "buyer", "customer normalized to buyer")

      local wrong_role = client.edge(
         "GET",
         "/api/v1/edge/flags",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. bearer_for("prn_flag_seller_other", "seller", "access"),
               ["X-Kinetix-App-Version"] = "2.1.0",
            },
         }
      )
      check.equal(flag_entry(wrong_role, "flash_sale_ui")["enabled"], false, "non-buyer role excluded")

      local vip = client.edge(
         "GET",
         "/api/v1/edge/flags",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. bearer_for("prn_flag_vip_1", "seller", "access"),
               ["X-Kinetix-App-Version"] = "2.0.0",
            },
         }
      )
      check.equal(flag_entry(vip, "flash_sale_ui")["enabled"], true, "allowlisted principal bypasses role/pct")

      local seller_cookie = flows.session_cookie("seller-web", "seller@example.test")
      local bff_flags = client.edge(
         "GET",
         "/bff/flags",
         { app = "seller-web", cookie = flows.session(seller_cookie) }
      )
      check.equal(bff_flags.status, 200, "browser session evaluates GET /bff/flags")
      check.equal(flag_entry(bff_flags, "courier_live_map")["enabled"], true, "default seller flag active")

      local put_disabled = client.edge(
         "PUT",
         "/bff/edge/flags/flash_sale_ui",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = '{"enabled":false}',
         }
      )
      check.equal(put_disabled.status, 200, "PUT enabled=false succeeds for flags")
      check.equal(client.flag(put_disabled, "enabled"), false, "flag switched off via PUT")

      local cleared = client.edge(
         "DELETE",
         "/bff/edge/flags/flash_sale_ui",
         { app = "backoffice", cookie = flows.session(admin_cookie) }
      )
      check.equal(cleared.status, 200, "flag reset")
      check.equal(#redis_admin.keys("edge:flag:flash_sale_ui"), 0, "flag redis key cleared")
   end)

   it("routes sticky canary cohorts, emits X-Kinetix-Experiment, and switches identity canary upstream", function()
      local admin_cookie = flows.admin_session_cookie()
      local order_canary_sub = "prn_canary_order_1"
      local order_bucket = rollout.bucket("canary", "order", order_canary_sub)

      local set_order = client.edge(
         "PUT",
         "/bff/edge/canaries/order",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = cjson.encode({
               enabled = true,
               percentage = order_bucket + 1,
               principals = { "prn_order_vip" },
               variant = "canary",
               ttlSeconds = 300,
               reason = "order canary test",
            }),
         }
      )
      check.equal(set_order.status, 200, "order canary updated")
      check.at_least(redis_admin.pttl("edge:canary:order"), 1, "canary key has positive TTL")

      local hit = client.edge(
         "GET",
         "/api/v1/orders/ORD-1",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. bearer_for(order_canary_sub, "customer", "access"),
               ["X-Kinetix-Experiment"] = "order=spoofed",
            },
         }
      )
      check.equal(hit.status, 200, "order API request forwarded")
      check.equal(api_headers_from(hit)["x-kinetix-experiment"], "order=canary", "order canary header emitted")

      local set_zero = client.edge(
         "PUT",
         "/bff/edge/canaries/order",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = cjson.encode({
               enabled = true,
               percentage = 0,
               principals = { "prn_order_vip" },
               variant = "canary",
            }),
         }
      )
      check.equal(set_zero.status, 200, "order canary narrowed to allowlist")

      local control = client.edge(
         "GET",
         "/api/v1/orders/ORD-2",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. bearer_for(order_canary_sub, "customer", "access"),
               ["X-Kinetix-Experiment"] = "order=canary",
            },
         }
      )
      check.equal(control.status, 200, "non-canary stays control")
      check.equal(
         api_headers_from(control)["x-kinetix-experiment"],
         "order=control",
         "spoofed experiment overridden with control"
      )

      local bff_vip_cookie = flows.session_cookie("seller-web", "seller@example.test")
      redis_admin.set_field("edge:session:" .. digest.sha256_hex(bff_vip_cookie), "principal_id", "prn_order_vip")
      local bff_hit = client.edge(
         "GET",
         "/bff/api/v1/orders/ORD-3",
         {
            app = "seller-web",
            cookie = flows.session(bff_vip_cookie),
            headers = { ["X-Kinetix-Experiment"] = "order=spoofed" },
         }
      )
      check.equal(bff_hit.status, 200, "bff forwarded order request")
      check.equal(api_headers_from(bff_hit)["x-kinetix-experiment"], "order=canary", "bff honours canary allowlist")

      local set_id_canary = client.edge(
         "PUT",
         "/bff/edge/canaries/identity",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = cjson.encode({
               enabled = true,
               percentage = 0,
               principals = { "prn_id_canary" },
               variant = "canary",
            }),
         }
      )
      check.equal(set_id_canary.status, 200, "identity canary configured")

      local id_primary = client.edge(
         "GET",
         "/api/v1/couriers/applications",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = { ["Authorization"] = "Bearer " .. bearer_for("prn_id_control", "admin", "access") },
         }
      )
      check.equal(id_primary.status, 200, "identity control succeeds")
      check.absent(client.header(id_primary, "X-Canary-Target"), "control hits primary identity upstream")

      local id_canary = client.edge(
         "GET",
         "/api/v1/couriers/applications",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = { ["Authorization"] = "Bearer " .. bearer_for("prn_id_canary", "admin", "access") },
         }
      )
      check.equal(id_canary.status, 200, "identity canary succeeds")
      check.equal(client.header(id_canary, "X-Canary-Target"), "identity-canary", "switched to canary upstream")

      local put_order_off = client.edge(
         "PUT",
         "/bff/edge/canaries/order",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = '{"enabled":false}',
         }
      )
      check.equal(put_order_off.status, 200, "PUT enabled=false succeeds for canaries")
      check.equal(client.flag(put_order_off, "enabled"), false, "canary disabled via PUT")
      check.equal(#redis_admin.keys("edge:canary:order"), 0, "order canary cleared on PUT enabled=false")

      local del_id = client.edge(
         "DELETE",
         "/bff/edge/canaries/identity",
         { app = "backoffice", cookie = flows.session(admin_cookie) }
      )
      check.equal(del_id.status, 200, "identity canary cleared")
      check.equal(#redis_admin.keys("edge:canary:identity"), 0, "canary redis key deleted")
   end)
end)
