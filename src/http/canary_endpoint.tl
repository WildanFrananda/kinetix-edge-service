local admin_guard = require("http.admin_guard")
local canaries = require("http.canaries")
local json_body = require("http.json_body")
local redis_store = require("adapters.redis_store")
local respond = require("http.respond")
local settings = require("http.settings")
local type RequestContext = require("types.request_context")

local record canary_endpoint
end

local MIN_TTL_SECONDS = 60
local MAX_TTL_SECONDS = 604800

local function service_from_uri(uri: string): string
   if uri == nil then
      return nil
   end

   local matched = string.match(uri, "^/bff/edge/canaries/([%a_]+)$")
   if matched == nil or not canaries.is_known(matched) then
      return nil
   end

   return string.lower(matched)
end

function canary_endpoint.list(request: RequestContext)
   local client, session = admin_guard.open_admin_session(request)
   if session == nil then
      return
   end

   redis_store.release(client)
   local items, unavailable = canaries.list(settings.current.environment)
   if unavailable then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   respond.json(200, { canaries = items }, nil)
end

function canary_endpoint.serve(request: RequestContext)
   local service = service_from_uri(ngx.var.uri)
   if service == nil then
      return respond.error("NOT_FOUND", request.request_id, nil)
   end

   local client, session = admin_guard.open_admin_session(request)
   if session == nil then
      return
   end

   redis_store.release(client)
   local environment = settings.current.environment

   if request.method == "GET" then
      local state, unavailable = canaries.get_state(environment, service)
      if unavailable then
         return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      end

      return respond.json(200, state, nil)
   end

   if request.method == "DELETE" then
      local cleared, unavailable = canaries.update(
         environment,
         service,
         session.principal_id,
         false,
         0,
         nil,
         nil,
         nil,
         nil,
         request.request_id
      )
      if unavailable then
         return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      end

      return respond.json(200, cleared, nil)
   end

   local body = json_body.object()
   local raw_enabled = body ~= nil and body["enabled"] or nil
   if not (raw_enabled is boolean) then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local enabled = raw_enabled as boolean
   local percentage, pct_ok = admin_guard.optional_integer(body, "percentage", 0, 100)
   local principals, principals_ok = admin_guard.optional_principals(body)
   local variant, variant_ok = admin_guard.optional_variant(body)
   local ttl_seconds, ttl_ok = admin_guard.optional_integer(body, "ttlSeconds", MIN_TTL_SECONDS, MAX_TTL_SECONDS)
   local reason, reason_ok = admin_guard.optional_reason(body)
   if not pct_ok or not principals_ok or not variant_ok or not ttl_ok or not reason_ok then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local updated, unavailable = canaries.update(
      environment,
      service,
      session.principal_id,
      enabled,
      percentage,
      principals,
      variant,
      ttl_seconds,
      reason,
      request.request_id
   )
   if unavailable then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   respond.json(200, updated, nil)
end

return canary_endpoint
