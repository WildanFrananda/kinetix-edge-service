local check = require("tests.support.check")
local turnstile = require("http.turnstile")
local type TurnstileState = require("types.turnstile_state")

describe("turnstile", function()
   it("extracts token from X-Turnstile-Token header before body fields", function()
      local from_header = turnstile.extract_token(
         { ["x-turnstile-token"] = "  tok-header  " },
         '{"turnstileToken":"tok-body"}'
      )
      check.equal(from_header, "tok-header", "header token trimmed and preferred")

      local from_camel = turnstile.extract_token({}, '{"turnstileToken":"tok-camel"}')
      check.equal(from_camel, "tok-camel", "camelCase body token extracted")

      local from_cf = turnstile.extract_token({}, '{"cf-turnstile-response":"tok-cf"}')
      check.equal(from_cf, "tok-cf", "cf-turnstile-response token extracted")

      check.absent(turnstile.extract_token({ ["x-turnstile-token"] = "   " }, "{}"), "blank token rejected")
      check.absent(
         turnstile.extract_token({ ["x-turnstile-token"] = string.rep("x", 4097) }, nil),
         "overlong token rejected"
      )
   end)

   it("bypasses check when unconfigured, disabled, or route not listed", function()
      local unconfigured = turnstile.check_with(false, nil, "login", {}, "{}", function(): boolean, boolean
         return false, false
      end)
      check.truthy(unconfigured.ok, "unconfigured allows request")

      local disabled_state: TurnstileState = {
         configured = true,
         enabled = false,
         routes = { "login" },
         reason = "off",
         updatedAt = "",
         updatedBy = "",
         expiresAt = "",
      }
      local disabled = turnstile.check_with(true, disabled_state, "login", {}, "{}", function(): boolean, boolean
         return false, false
      end)
      check.truthy(disabled.ok, "disabled toggle allows request")

      local narrow_state: TurnstileState = {
         configured = true,
         enabled = true,
         routes = { "checkout" },
         reason = "checkout only",
         updatedAt = "",
         updatedBy = "",
         expiresAt = "",
      }
      local unlisted = turnstile.check_with(true, narrow_state, "login", {}, "{}", function(): boolean, boolean
         return false, false
      end)
      check.truthy(unlisted.ok, "unlisted route skipped")
   end)

   it("enforces missing, rejected, unavailable, and valid tokens cleanly", function()
      local missing = turnstile.check_with(true, nil, "checkout", {}, "{}", function(): boolean, boolean
         return true, false
      end)
      check.falsy(missing.ok, "missing token refused")
      check.equal(missing.error_code, "BOT_CHALLENGE_REQUIRED", "missing code")

      local failed = turnstile.check_with(
         true,
         nil,
         "checkout",
         { ["x-turnstile-token"] = "bad" },
         "{}",
         function(): boolean, boolean
            return false, false
         end
      )
      check.falsy(failed.ok, "rejected token refused")
      check.equal(failed.error_code, "BOT_CHALLENGE_FAILED", "failed code")

      local down = turnstile.check_with(
         true,
         nil,
         "checkout",
         { ["x-turnstile-token"] = "tok" },
         "{}",
         function(): boolean, boolean
            return false, true
         end
      )
      check.falsy(down.ok, "unavailable verification fails closed")
      check.truthy(down.unavailable, "marked unavailable")
      check.equal(down.error_code, "BOT_CHALLENGE_UNAVAILABLE", "unavailable code")

      local passed = turnstile.check_with(
         true,
         nil,
         "checkout",
         { ["x-turnstile-token"] = "good" },
         "{}",
         function(tok: string): boolean, boolean
            return tok == "good", false
         end
      )
      check.truthy(passed.ok, "valid token passes")
      check.equal(passed.reason, "passed", "passed reason")
   end)

   it("returns BFF challenge URL for browser app requests and API challenge URL for direct API calls", function()
      check.equal(
         turnstile.challenge_url_for({
            method = "POST",
            headers = {},
            request_id = "req-1",
            client_address = "127.0.0.1",
            app = nil,
         }),
         "/api/v1/edge/turnstile/challenge",
         "direct API uses api challenge path"
      )
      check.equal(
         turnstile.challenge_url_for({
            method = "POST",
            headers = {},
            request_id = "req-2",
            client_address = "127.0.0.1",
            app = {
               name = "seller-web",
               client = "seller-web",
               host = "seller.localhost:8443",
               hostname = "seller.localhost",
               origin = "https://seller.localhost:8443",
               roles = { "seller", "customer" },
               enrolment = false,
               sign_up = true,
               passkeys = false,
               turnstile = true,
               merchant_socket_roles = { "seller" },
               persistent_cookie = true,
               idle_seconds = 604800,
               absolute_seconds = 2592000,
            },
         }),
         "/bff/turnstile/challenge",
         "BFF app uses same-origin bff challenge path"
      )
   end)
end)
