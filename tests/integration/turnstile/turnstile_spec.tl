local cjson = require("cjson.safe")
local check = require("tests.support.check")
local client = require("tests.support.client")
local fake = require("tests.support.fake")
local flows = require("tests.support.flows")
local redis_admin = require("tests.support.redis_admin")
local scenario = require("tests.support.scenario")

local function encode_b64url(text: string): string
   local encoded = ngx.encode_base64(text, true)
   return (string.gsub(string.gsub(encoded, "+", "-"), "/", "_"))
end

local function buyer_bearer(): string
   local header = encode_b64url('{"alg":"RS256","typ":"JWT"}')
   local encoded_payload = cjson.encode({
      sub = "prn_turnstile_1",
      role = "customer",
      token_use = "access",
      aud = "kinetix",
   })
   local payload = encode_b64url(encoded_payload)
   return header .. "." .. payload .. ".sig"
end

describe("X3 Cloudflare Turnstile bot challenge verification", function()
   before_each(function()
      fake.reset()
      redis_admin.flush()
   end)

   it("verifies tokens across login, register, and checkout and respects admin route toggles", function()
      local missing_login = client.edge(
         "POST",
         "/api/v1/auth/login",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            body = '{"email":"seller@example.test","password":"correct-password"}',
         }
      )
      check.equal(missing_login.status, 403, "missing token refused on API login")
      check.equal(client.text(missing_login, "error"), "BOT_CHALLENGE_REQUIRED", "required error code")
      check.equal(fake.count("login"), 0, "identity never called without Turnstile token")

      local bad_register = client.edge(
         "POST",
         "/api/v1/auth/register",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = { ["X-Turnstile-Token"] = "fail-token" },
            body = '{"email":"bot@example.test","password":"correct-password"}',
         }
      )
      check.equal(bad_register.status, 403, "invalid token refused on register")
      check.equal(client.text(bad_register, "error"), "BOT_CHALLENGE_FAILED", "failed error code")
      check.equal(
         client.text(bad_register, "challengeUrl"),
         "/api/v1/edge/turnstile/challenge",
         "403 advertises hosted challenge URL"
      )

      local challenge_page = client.edge(
         "GET",
         "/api/v1/edge/turnstile/challenge",
         { host = "api.localhost:8443", omit_origin = true }
      )
      check.equal(challenge_page.status, 200, "hosted challenge page served when configured")
      check.equal(
         client.header(challenge_page, "Content-Type"),
         "text/html; charset=utf-8",
         "challenge content type"
      )
      check.equal(client.header(challenge_page, "Cache-Control"), "no-store", "challenge no-store")
      check.equal(client.header(challenge_page, "X-Frame-Options"), "DENY", "challenge x-frame-options")
      local csp = client.header(challenge_page, "Content-Security-Policy")
      check.present(string.find(csp, "script-src 'nonce-", 1, true), "challenge nonce csp")
      check.present(string.find(csp, "https://challenges.cloudflare.com", 1, true), "challenge cloudflare csp")
      check.present(string.find(csp, "frame-ancestors 'none'", 1, true), "challenge frame-ancestors none")
      check.present(
         string.find(challenge_page.body, "sitekey: 'turnstile-test-site-key'", 1, true),
         "challenge page embeds server site key"
      )

      local outage_checkout = client.edge(
         "POST",
         "/api/v1/orders/checkout",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. buyer_bearer(),
               ["Idempotency-Key"] = "idem-ts-1",
               ["X-Turnstile-Token"] = "unavailable-token",
            },
            body = '{"addressId":1}',
         }
      )
      check.equal(outage_checkout.status, 503, "Turnstile 5xx fails closed with 503")
      check.equal(client.text(outage_checkout, "error"), "BOT_CHALLENGE_UNAVAILABLE", "unavailable error code")

      local ok_login = client.edge(
         "POST",
         "/api/v1/auth/login",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["X-Kinetix-Client"] = "seller-web",
               ["X-Turnstile-Token"] = "valid-token",
            },
            body = '{"email":"seller@example.test","password":"correct-password"}',
         }
      )
      check.equal(ok_login.status, 200, "valid header token admits API login")

      local ok_body_register = client.edge(
         "POST",
         "/bff/register",
         {
            body = client.json({
               email = "human@example.test",
               password = "a-long-enough-password",
               turnstileToken = "valid-token",
            }),
         }
      )
      check.equal(ok_body_register.status, 201, "valid body turnstileToken admits BFF register")

      local ok_checkout = client.edge(
         "POST",
         "/api/v1/orders/checkout",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. buyer_bearer(),
               ["Idempotency-Key"] = "idem-ts-2",
               ["X-Turnstile-Token"] = "valid-token",
            },
            body = '{"addressId":1}',
         }
      )
      check.equal(ok_checkout.status, 200, "valid token admits checkout")

      local bff_missing = client.edge(
         "POST",
         "/bff/login",
         {
            body = client.json({ email = "seller@example.test", password = "correct-password" }),
         }
      )
      check.equal(bff_missing.status, 403, "missing token refused on seller-web BFF login")
      check.equal(client.text(bff_missing, "error"), "BOT_CHALLENGE_REQUIRED", "BFF login required code")
      check.equal(
         client.text(bff_missing, "challengeUrl"),
         "/bff/turnstile/challenge",
         "BFF login advertises same-origin BFF challenge URL"
      )

      local bff_challenge = client.edge("GET", "/bff/turnstile/challenge", { app = "seller-web" })
      check.equal(bff_challenge.status, 200, "seller-web serves same-origin BFF challenge iframe")
      check.equal(
         client.header(bff_challenge, "Content-Type"),
         "text/html; charset=utf-8",
         "BFF challenge content type"
      )
      check.equal(client.header(bff_challenge, "Cache-Control"), "no-store", "BFF challenge no-store")
      check.equal(client.header(bff_challenge, "X-Frame-Options"), "SAMEORIGIN", "BFF challenge allows same-origin")
      local bff_csp = client.header(bff_challenge, "Content-Security-Policy")
      check.present(string.find(bff_csp, "frame-ancestors 'self'", 1, true), "BFF challenge frame-ancestors self")
      check.present(
         string.find(bff_challenge.body, 'var targetOrigin = "https://seller.localhost:8443";', 1, true),
         "BFF challenge pins postMessage origin"
      )
      check.present(
         string.find(bff_challenge.body, "sitekey: 'turnstile-test-site-key'", 1, true),
         "BFF challenge embeds server site key"
      )

      local backoffice_challenge = client.edge("GET", "/bff/turnstile/challenge", { app = "backoffice" })
      check.equal(backoffice_challenge.status, 404, "backoffice does not offer BFF challenge route")

      local admin_sign_in = client.edge(
         "POST",
         "/bff/login",
         {
            app = "backoffice",
            body = client.json({ email = "admin-2fa@example.test", password = scenario.password }),
         }
      )
      check.equal(admin_sign_in.status, 200, "backoffice login succeeds without Turnstile token")
      local pending = client.cookie_value(admin_sign_in, "__Host-kx_pending")
      local admin_verified = client.edge(
         "POST",
         "/bff/2fa/verify",
         { app = "backoffice", cookie = flows.pending(pending), body = client.json({ code = scenario.code }) }
      )
      check.equal(admin_verified.status, 200, "admin 2FA succeeds")
      local admin_cookie = client.cookie_value(admin_verified, "__Host-kx_session")

      local narrow = client.edge(
         "PUT",
         "/bff/edge/turnstile",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = cjson.encode({
               enabled = true,
               routes = { "checkout" },
               ttlSeconds = 300,
               reason = "disable turnstile on login during outage",
            }),
         }
      )
      check.equal(narrow.status, 200, "turnstile narrowed to checkout only")
      check.at_least(redis_admin.pttl("edge:turnstile:config"), 1, "turnstile config key has TTL")

      local login_no_token = client.edge(
         "POST",
         "/api/v1/auth/login",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = { ["X-Kinetix-Client"] = "seller-web" },
            body = '{"email":"seller@example.test","password":"correct-password"}',
         }
      )
      check.equal(login_no_token.status, 200, "login succeeds without token when exempted from routes")

      local checkout_still_blocked = client.edge(
         "POST",
         "/api/v1/orders/checkout",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. buyer_bearer(),
               ["Idempotency-Key"] = "idem-ts-3",
            },
            body = '{"addressId":1}',
         }
      )
      check.equal(checkout_still_blocked.status, 403, "checkout still protected by Turnstile")

      local turn_off = client.edge(
         "PUT",
         "/bff/edge/turnstile",
         {
            app = "backoffice",
            cookie = flows.session(admin_cookie),
            body = '{"enabled":false}',
         }
      )
      check.equal(turn_off.status, 200, "turnstile disabled via PUT enabled=false")
      check.equal(client.flag(turn_off, "enabled"), false, "disabled flag saved")

      local checkout_bypassed = client.edge(
         "POST",
         "/api/v1/orders/checkout",
         {
            host = "api.localhost:8443",
            omit_origin = true,
            headers = {
               ["Authorization"] = "Bearer " .. buyer_bearer(),
               ["Idempotency-Key"] = "idem-ts-4",
            },
            body = '{"addressId":1}',
         }
      )
      check.equal(checkout_bypassed.status, 200, "checkout bypassed while turnstile toggled off")
   end)
end)
