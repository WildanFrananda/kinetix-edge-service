local forwarding = require("config.forwarding")
local webhook = require("config.webhook")
local type ApiRouteRule = require("types.api_route_rule")

local record api_routes
   rules: {ApiRouteRule}
end

local ALL_ROLES: {string} = {
   "customer",
   "buyer",
   "seller",
   "merchant",
   "courier",
   "driver",
   "admin",
   "staff",
}

local BUYER_ROLES: {string} = { "customer", "buyer" }
local SELLER_ROLES: {string} = { "seller", "merchant" }
local COURIER_ROLES: {string} = { "courier", "driver" }
local ADMIN_ROLES: {string} = { "admin" }
local ORDER_READ_ROLES: {string} = { "customer", "buyer", "seller", "merchant", "admin", "staff" }
local PAYMENT_ROLES: {string} = { "customer", "buyer", "seller", "merchant", "courier", "driver", "admin" }

api_routes.rules = {
   {
      name = "/api/v1/auth/login",
      prefix = "/api/v1/auth/login",
      exact = true,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = false,
      rate_limit_group = "auth_login",
      kill_switch = "login",
   },
   {
      name = "/api/v1/auth/register",
      prefix = "/api/v1/auth/register",
      exact = true,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = false,
      rate_limit_group = "auth_register",
      kill_switch = "register",
   },
   {
      name = "/api/v1/auth/refresh",
      prefix = "/api/v1/auth/refresh",
      exact = true,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = false,
      rate_limit_group = "auth_public",
   },
   {
      name = "/api/v1/auth/2fa/verify",
      prefix = "/api/v1/auth/2fa/verify",
      exact = true,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = false,
      rate_limit_group = "auth_public",
   },
   {
      name = "/api/v1/auth/2fa/passkey/options",
      prefix = "/api/v1/auth/2fa/passkey/options",
      exact = true,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = false,
      rate_limit_group = "auth_public",
   },
   {
      name = "/api/v1/auth/2fa/passkey/verify",
      prefix = "/api/v1/auth/2fa/passkey/verify",
      exact = true,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = false,
      rate_limit_group = "auth_public",
   },
   {
      name = "/api/v1/auth/2fa/setup/{id}",
      prefix = "/api/v1/auth/2fa/setup",
      exact = false,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = false,
      rate_limit_group = "auth_public",
   },
   {
      name = "/api/v1/auth/2fa/enable/{id}",
      prefix = "/api/v1/auth/2fa/enable",
      exact = false,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = false,
      rate_limit_group = "auth_public",
   },
   {
      name = "/api/v1/auth/logout",
      prefix = "/api/v1/auth/logout",
      exact = true,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = true,
      allowed_roles = ALL_ROLES,
      rate_limit_group = "api_user",
   },
   {
      name = "/api/v1/auth/{path}",
      prefix = "/api/v1/auth",
      exact = false,
      methods = forwarding.methods,
      target = "identity",
      max_body_bytes = 32768,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = true,
      allowed_roles = ALL_ROLES,
      rate_limit_group = "api_user",
   },
   {
      name = "/api/v1/couriers/register",
      prefix = "/api/v1/couriers/register",
      exact = true,
      methods = { "POST" },
      target = "identity",
      max_body_bytes = 32768,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = false,
      rate_limit_group = "auth_register",
      kill_switch = "register",
   },
   {
      name = "/api/v1/couriers/{path}",
      prefix = "/api/v1/couriers",
      exact = false,
      methods = forwarding.methods,
      target = "identity",
      max_body_bytes = 65536,
      require_json = true,
      require_idempotency = false,
      strip_client_header = false,
      require_auth = true,
      allowed_roles = ADMIN_ROLES,
      rate_limit_group = "api_admin",
   },
   {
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
      allowed_roles = BUYER_ROLES,
      rate_limit_group = "checkout",
      kill_switch = "checkout",
   },
   {
      name = "/api/v1/orders/my-orders",
      prefix = "/api/v1/orders/my-orders",
      exact = true,
      methods = { "GET" },
      target = "api",
      max_body_bytes = 65536,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = BUYER_ROLES,
      rate_limit_group = "api_user",
   },
   {
      name = "/api/v1/orders/search",
      prefix = "/api/v1/orders/search",
      exact = true,
      methods = { "GET" },
      target = "api",
      max_body_bytes = 65536,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = ADMIN_ROLES,
      rate_limit_group = "api_admin",
   },
   {
      name = "/api/v1/orders/sagas/{path}",
      prefix = "/api/v1/orders/sagas",
      exact = false,
      methods = forwarding.methods,
      target = "api",
      max_body_bytes = 65536,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = ADMIN_ROLES,
      rate_limit_group = "api_admin",
   },
   {
      name = "/api/v1/orders/returns/needs-attention",
      prefix = "/api/v1/orders/returns/needs-attention",
      exact = true,
      methods = { "GET" },
      target = "api",
      max_body_bytes = 65536,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = ADMIN_ROLES,
      rate_limit_group = "api_admin",
   },
   {
      name = "/api/v1/orders/{path}",
      prefix = "/api/v1/orders",
      exact = false,
      methods = forwarding.methods,
      target = "api",
      max_body_bytes = 65536,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = ORDER_READ_ROLES,
      rate_limit_group = "api_user",
   },
   {
      name = "/api/v1/cart/{path}",
      prefix = "/api/v1/cart",
      exact = false,
      methods = forwarding.methods,
      target = "api",
      max_body_bytes = 32768,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = BUYER_ROLES,
      rate_limit_group = "api_user",
      kill_switch = "cart",
   },
   {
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
      allowed_roles = BUYER_ROLES,
      rate_limit_group = "topup",
      kill_switch = "topup",
   },
   {
      name = "/api/v1/payment/wallet/customer/topup/{referenceNumber}/cancel",
      prefix = "/api/v1/payment/wallet/customer/topup",
      exact = false,
      suffix = "/cancel",
      methods = { "POST" },
      target = "api",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = BUYER_ROLES,
      rate_limit_group = "topup",
      kill_switch = "topup",
   },
   {
      name = "/api/v1/payment/wallet/customer/{path}",
      prefix = "/api/v1/payment/wallet/customer",
      exact = false,
      methods = { "GET" },
      target = "api",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = BUYER_ROLES,
      rate_limit_group = "api_user",
      kill_switch = "payment",
   },
   {
      name = "/api/v1/payment/wallet/merchant/{path}",
      prefix = "/api/v1/payment/wallet/merchant",
      exact = false,
      methods = { "GET" },
      target = "api",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = SELLER_ROLES,
      rate_limit_group = "api_user",
      kill_switch = "payment",
   },
   {
      name = "/api/v1/payment/wallet/driver/{path}",
      prefix = "/api/v1/payment/wallet/driver",
      exact = false,
      methods = { "GET" },
      target = "api",
      max_body_bytes = 16384,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = COURIER_ROLES,
      rate_limit_group = "api_user",
      kill_switch = "payment",
   },
   {
      name = "/api/v1/payment/gateway/midtrans/notifications",
      prefix = "/api/v1/payment/gateway/midtrans/notifications",
      exact = true,
      methods = { "POST" },
      target = "api",
      max_body_bytes = 65536,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = false,
      allowed_cidrs = webhook.midtrans_cidrs,
   },
   {
      name = "/api/v1/payment/{path}",
      prefix = "/api/v1/payment",
      exact = false,
      methods = forwarding.methods,
      target = "api",
      max_body_bytes = 65536,
      require_json = true,
      require_idempotency = false,
      strip_client_header = true,
      require_auth = true,
      allowed_roles = PAYMENT_ROLES,
      rate_limit_group = "api_user",
      kill_switch = "payment",
   },
}

local function matches_rule(rule: ApiRouteRule, uri: string): boolean
   if rule.exact then
      return uri == rule.prefix
   end

   if rule.suffix ~= nil then
      local prefix_with_slash = rule.prefix .. "/"
      if string.sub(uri, 1, #prefix_with_slash) ~= prefix_with_slash then
         return false
      end

      if #uri <= #prefix_with_slash + #rule.suffix then
         return false
      end

      if string.sub(uri, #uri - #rule.suffix + 1) ~= rule.suffix then
         return false
      end

      local segment = string.sub(uri, #prefix_with_slash + 1, #uri - #rule.suffix)
      return #segment > 0 and string.find(segment, "/", 1, true) == nil
   end

   return uri == rule.prefix or string.sub(uri, 1, #rule.prefix + 1) == rule.prefix .. "/"
end

function api_routes.match(uri: string): ApiRouteRule
   if uri == nil then
      return nil
   end

   for _, rule in ipairs(api_routes.rules) do
      if matches_rule(rule, uri) then
         return rule
      end
   end

   return nil
end

return api_routes
