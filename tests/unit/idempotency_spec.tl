local check = require("tests.support.check")
local idempotency = require("http.idempotency")
local type ApiRouteRule = require("types.api_route_rule")
local type Environment = require("types.environment")
local type PrincipalClaims = require("types.principal_claims")
local type RequestContext = require("types.request_context")

local ENV: Environment = {
   redis_host = "127.0.0.1",
   redis_port = 6379,
   redis_user = "edge",
   redis_password = "pw",
   identity_url = "http://identity:5000",
   api_upstream = "http://gateway:8000",
   backoffice_origins = {},
   seller_host = "seller.localhost",
   service_version = "test",
}

local CHECKOUT_RULE: ApiRouteRule = {
   name = "/api/v1/orders/checkout",
   prefix = "/api/v1/orders/checkout",
   exact = true,
   methods = { "POST" },
   target = "api",
   max_body_bytes = 65536,
   require_json = true,
   require_idempotency = true,
   strip_client_header = true,
   require_auth = true,
}

local TOPUP_RULE: ApiRouteRule = {
   name = "/api/v1/payment/wallet/customer/topup",
   prefix = "/api/v1/payment/wallet/customer/topup",
   exact = true,
   methods = { "POST" },
   target = "api",
   max_body_bytes = 16384,
   require_json = true,
   require_idempotency = true,
   strip_client_header = true,
   require_auth = true,
}

local BUYER_CLAIMS: PrincipalClaims = {
   has_bearer = true,
   valid_shape = true,
   sub = "prn_buyer_1",
   role = "customer",
   token_use = "access",
   audience_ok = true,
   principal_class = "buyer",
}

local REQUEST: RequestContext = {
   request_id = "req-1",
   client_address = "198.51.100.1",
   locale = "en",
   method = "POST",
   headers = { ["idempotency-key"] = "idem-secret-123" },
}

describe("idempotency", function()
   it("hashes Redis lock keys without raw principal or idempotency key and isolates by subject and route", function()
      local k1 = idempotency.key_for(CHECKOUT_RULE.name, "prn_buyer_1", "idem-secret-123")
      local k2 = idempotency.key_for(CHECKOUT_RULE.name, "prn_buyer_2", "idem-secret-123")
      local k3 = idempotency.key_for(TOPUP_RULE.name, "prn_buyer_1", "idem-secret-123")
      local k_trimmed = idempotency.key_for(CHECKOUT_RULE.name, "prn_buyer_1", "  idem-secret-123  ")

      check.matches(k1, "^edge:idem:%x+$", "prefixed sha256 key")
      check.equal(#k1, 10 + 64, "fixed digest length")
      check.excludes(k1, "prn_buyer_1", "no raw sub in key")
      check.excludes(k1, "idem-secret-123", "no raw idempotency key")
      check.differ(k1, k2, "different principals get distinct keys")
      check.differ(k1, k3, "different routes get distinct keys")
      check.equal(k1, k_trimmed, "trimmed key normalizes identically")
   end)

   it("acquires a lock on claim, refuses in-flight duplicates, and fails closed when Redis is unavailable", function()
      local seen_ttl = 0
      local claimed = idempotency.acquire_with(
         function(_env: Environment, _key: string, ttl_ms: integer): boolean, boolean, string
            seen_ttl = ttl_ms
            return true, false, "owner-1"
         end,
         ENV,
         CHECKOUT_RULE,
         REQUEST,
         BUYER_CLAIMS
      )
      check.truthy(claimed.ok, "acquired")
      check.equal(claimed.unavailable, false, "not unavailable")
      check.equal(claimed.owner, "owner-1", "owner stored")
      check.equal(seen_ttl, 95000, "lock ttl passed")

      local in_flight = idempotency.acquire_with(
         function(_env: Environment, _key: string, _ttl_ms: integer): boolean, boolean, string
            return false, false, nil
         end,
         ENV,
         CHECKOUT_RULE,
         REQUEST,
         BUYER_CLAIMS
      )
      check.equal(in_flight.ok, false, "in-flight rejected")
      check.equal(in_flight.unavailable, false, "not unavailable on conflict")

      local down = idempotency.acquire_with(
         function(_env: Environment, _key: string, _ttl_ms: integer): boolean, boolean, string
            return false, true, nil
         end,
         ENV,
         CHECKOUT_RULE,
         REQUEST,
         BUYER_CLAIMS
      )
      check.equal(down.ok, false, "refused when Redis unavailable")
      check.equal(down.unavailable, true, "marked unavailable")
   end)

   it("releases the lock while safely inside the lease window and skips release near expiry", function()
      local released = 0
      local claim = {
         ok = true,
         unavailable = false,
         key = "edge:idem:abc",
         owner = "owner-1",
         claimed_at_ms = 100000,
      }
      local function count_release(_env: Environment, _key: string, _owner: string)
         released = released + 1
      end

      idempotency.release_with(count_release, 110000, ENV, claim)
      check.equal(released, 1, "released when comfortably inside lease")

      idempotency.release_with(count_release, 190000, ENV, claim)
      check.equal(released, 1, "skipped release within 5s guard window")
   end)
end)
