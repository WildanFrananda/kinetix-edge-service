local admin_guard = require("http.admin_guard")
local json_body = require("http.json_body")
local redis_store = require("adapters.redis_store")
local respond = require("http.respond")
local rollout = require("http.rollout")
local settings = require("http.settings")
local turnstile = require("http.turnstile")
local type cjson = require("cjson.safe")
local type RequestContext = require("types.request_context")

local record turnstile_endpoint
end

local MIN_TTL_SECONDS = 60
local MAX_TTL_SECONDS = 2592000

local function optional_routes(doc: cjson.Document): {string}, boolean
   local routes, ok = admin_guard.optional_string_list(doc, "routes", 3, 16, "^[a-z]+$", true)
   if not ok or routes == nil then
      return routes, ok
   end

   for _, route_key in ipairs(routes) do
      if not rollout.contains(turnstile.known_routes, route_key) then
         return nil, false
      end
   end

   return routes, true
end

function turnstile_endpoint.serve(request: RequestContext)
   local client, session = admin_guard.open_admin_session(request)
   if session == nil then
      return
   end

   redis_store.release(client)
   local environment = settings.current.environment

   if request.method == "GET" then
      local state, unavailable = turnstile.get_state(environment)
      if unavailable then
         return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      end

      return respond.json(200, state, nil)
   end

   if request.method == "DELETE" then
      local state, unavailable = turnstile.reset(environment, session.principal_id, request.request_id)
      if unavailable then
         return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      end

      return respond.json(200, state, nil)
   end

   if not turnstile.is_configured(environment) then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local body = json_body.object()
   local enabled, enabled_ok = admin_guard.required_boolean(body, "enabled")
   if not enabled_ok then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local routes, routes_ok = optional_routes(body)
   local ttl_seconds, ttl_ok = admin_guard.optional_integer(body, "ttlSeconds", MIN_TTL_SECONDS, MAX_TTL_SECONDS)
   local reason, reason_ok = admin_guard.optional_reason(body)
   if not routes_ok or not ttl_ok or not reason_ok then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local updated, unavailable = turnstile.update(
      environment,
      session.principal_id,
      enabled,
      routes,
      ttl_seconds,
      reason,
      request.request_id
   )
   if unavailable then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   respond.json(200, updated, nil)
end

return turnstile_endpoint
