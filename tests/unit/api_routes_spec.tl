local api_routes = require("config.api_routes")
local check = require("tests.support.check")

describe("api_routes", function()
   it("matches specific checkout and payment routes before prefixes", function()
      local checkout = api_routes.match("/api/v1/orders/checkout")
      check.present(checkout, "checkout matched")
      check.equal(checkout.name, "/api/v1/orders/checkout", "checkout template")
      check.truthy(checkout.require_idempotency, "checkout requires idempotency")

      local order_detail = api_routes.match("/api/v1/orders/ORD-123")
      check.present(order_detail, "order prefix matched")
      check.equal(order_detail.name, "/api/v1/orders/{path}", "order template")
      check.falsy(order_detail.require_idempotency, "order GET does not require idempotency")

      local topup = api_routes.match("/api/v1/payment/wallet/customer/topup")
      check.present(topup, "topup matched")
      check.truthy(topup.require_idempotency, "topup requires idempotency")

      local topup_cancel = api_routes.match("/api/v1/payment/wallet/customer/topup/TOPUP-123/cancel")
      check.present(topup_cancel, "topup cancel matched")
      check.equal(
         topup_cancel.name,
         "/api/v1/payment/wallet/customer/topup/{referenceNumber}/cancel",
         "topup cancel template"
      )
      check.equal(topup_cancel.methods[1], "POST", "topup cancel allows POST")
      check.falsy(topup_cancel.require_idempotency, "topup cancel does not require idempotency")
      check.equal(topup_cancel.rate_limit_group, "topup", "topup cancel uses topup rate limit")

      local topup_policy = api_routes.match("/api/v1/payment/wallet/customer/topup/policy")
      check.present(topup_policy, "topup policy matched")
      check.equal(
         topup_policy.name,
         "/api/v1/payment/wallet/customer/{path}",
         "topup policy falls under GET customer route"
      )
      check.equal(topup_policy.methods[1], "GET", "topup policy allows GET")

      local topup_nested_cancel = api_routes.match("/api/v1/payment/wallet/customer/topup/a/b/cancel")
      check.present(topup_nested_cancel, "nested cancel falls back to GET-only customer route")
      check.equal(
         topup_nested_cancel.name,
         "/api/v1/payment/wallet/customer/{path}",
         "nested cancel does not match single-segment cancel route"
      )

      local webhook = api_routes.match("/api/v1/payment/gateway/midtrans/notifications")
      check.present(webhook, "midtrans webhook matched")
      check.falsy(webhook.require_idempotency, "webhook does not require idempotency")
   end)

   it("routes identity paths to identity and ignores unconfigured prefixes", function()
      local login = api_routes.match("/api/v1/auth/login")
      check.present(login, "login matched")
      check.equal(login.target, "identity", "identity target")
      check.falsy(login.strip_client_header, "keeps client header for identity")
      check.falsy(login.require_auth, "login is public")

      local logout = api_routes.match("/api/v1/auth/logout")
      check.present(logout, "logout matched")
      check.truthy(logout.require_auth, "logout requires auth")

      local passkey_verify = api_routes.match("/api/v1/auth/2fa/passkey/verify")
      check.present(passkey_verify, "passkey verify matched")
      check.falsy(passkey_verify.require_auth, "passkey verify stays public")

      local setup_2fa = api_routes.match("/api/v1/auth/2fa/setup/42")
      check.present(setup_2fa, "2fa setup matched")
      check.falsy(setup_2fa.require_auth, "2fa setup lets identity check enrolment bearer")
      check.equal(setup_2fa.rate_limit_group, "auth_public", "2fa setup keeps rate limit")

      local enable_2fa = api_routes.match("/api/v1/auth/2fa/enable/42")
      check.present(enable_2fa, "2fa enable matched")
      check.falsy(enable_2fa.require_auth, "2fa enable lets identity check enrolment bearer")
      check.equal(enable_2fa.rate_limit_group, "auth_public", "2fa enable keeps rate limit")

      local disable_2fa = api_routes.match("/api/v1/auth/2fa/disable/42")
      check.present(disable_2fa, "2fa disable matched")
      check.truthy(disable_2fa.require_auth, "2fa disable still requires access token")

      local courier_apps = api_routes.match("/api/v1/couriers/applications")
      check.present(courier_apps, "courier apps matched")
      check.truthy(courier_apps.require_auth, "courier apps require auth")
      check.equal(courier_apps.allowed_roles[1], "admin", "courier apps require admin")

      local order_quote = api_routes.match("/api/v1/orders/quote")
      check.present(order_quote, "order quote matched")
      check.truthy(order_quote.require_auth, "order quote requires auth")
      check.falsy(order_quote.require_idempotency, "order quote is read-only and does not require idempotency")
      check.equal(order_quote.kill_switch, "checkout", "order quote shares checkout kill switch")
      check.equal(order_quote.allowed_roles[1], "customer", "order quote is buyer-only")

      local midtrans = api_routes.match("/api/v1/payment/gateway/midtrans/notifications")
      check.present(midtrans, "webhook matched")
      check.present(midtrans.allowed_cidrs, "webhook configures Midtrans CIDRs")

      check.absent(api_routes.match("/api/v1/products"), "unlisted API prefix not matched")
   end)
end)
