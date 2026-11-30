local admin_guard = require("http.admin_guard")
local app_version = require("http.app_version")
local canaries = require("http.canaries")
local clock = require("adapters.clock")
local context = require("http.context")
local flags = require("http.flags")
local json_body = require("http.json_body")
local metrics = require("adapters.metrics")
local principal = require("http.principal")
local redis_store = require("adapters.redis_store")
local respond = require("http.respond")
local session_use = require("http.session_use")
local sessions = require("http.sessions")
local settings = require("http.settings")
local type RequestContext = require("types.request_context")

local record flag_endpoint
end

local MIN_TTL_SECONDS = 60
local MAX_TTL_SECONDS = 2592000

local function flag_from_uri(uri: string): string
   if uri == nil then
      return nil
   end

   local matched = string.match(uri, "^/bff/edge/flags/([%a0-9_]+)$")
   if matched == nil or not flags.is_known(matched) then
      return nil
   end

   return string.lower(matched)
end

local function optional_min_app_version(raw: string): string, boolean
   if raw == nil or raw == "" then
      return "", true
   end

   local major, _, _ = app_version.parse_semver(raw)
   if major == nil then
      return nil, false
   end

   return raw, true
end

local function serve_evaluated(
   request_id: string,
   sub: string,
   role: string,
   principal_class: string,
   client_app_version: string
)
   local environment = settings.current.environment
   local evaluated_flags, flags_down = flags.evaluate_all(environment, sub, role, client_app_version)
   if flags_down then
      metrics.decision("flag", "unavailable")
      return respond.error("SESSION_STORE_UNAVAILABLE", request_id, nil)
   end

   local experiments, canaries_down = canaries.evaluate_all(environment, sub)
   if canaries_down then
      metrics.decision("flag", "unavailable")
      return respond.error("SESSION_STORE_UNAVAILABLE", request_id, nil)
   end

   metrics.decision("flag", "evaluated")
   respond.json(
      200,
      {
         flags = evaluated_flags,
         experiments = experiments,
         principalClass = principal_class,
         evaluatedAt = clock.iso8601(clock.now_ms()),
      },
      nil
   )
end

function flag_endpoint.serve_public(request: RequestContext)
   local authorization = context.single(request.headers, "authorization")
   local claims = principal.inspect(authorization, "kinetix")
   if claims.has_bearer then
      if not claims.valid_shape
         or claims.sub == nil
         or claims.sub == ""
         or claims.token_use ~= "access"
         or not claims.audience_ok
      then
         metrics.decision("auth", "token_required")
         return respond.error("TOKEN_REQUIRED", request.request_id, nil)
      end
   end

   local raw_version = context.single(request.headers, "x-kinetix-app-version")
   local major, _, _ = app_version.parse_semver(raw_version)
   local safe_version = major ~= nil and raw_version or ""

   ngx.var.edge_principal_class = claims.principal_class
   serve_evaluated(request.request_id, claims.sub, claims.role, claims.principal_class, safe_version)
end

function flag_endpoint.serve_session(request: RequestContext)
   local client = sessions.open()
   if client == nil then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   local session = session_use.usable(client, request)
   redis_store.release(client)
   if session == nil then
      return
   end

   local role = session.role or ""
   local p_class = principal.class_of_role(role)
   serve_evaluated(request.request_id, session.principal_id, role, p_class, "")
end

function flag_endpoint.list(request: RequestContext)
   local client, session = admin_guard.open_admin_session(request)
   if session == nil then
      return
   end

   redis_store.release(client)
   local items, unavailable = flags.list(settings.current.environment)
   if unavailable then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   respond.json(200, { flags = items }, nil)
end

function flag_endpoint.serve_admin(request: RequestContext)
   local name = flag_from_uri(ngx.var.uri)
   if name == nil then
      return respond.error("NOT_FOUND", request.request_id, nil)
   end

   local client, session = admin_guard.open_admin_session(request)
   if session == nil then
      return
   end

   redis_store.release(client)
   local environment = settings.current.environment

   if request.method == "GET" then
      local state, unavailable = flags.get_state(environment, name)
      if unavailable then
         return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      end

      return respond.json(200, state, nil)
   end

   if request.method == "DELETE" then
      local state, unavailable = flags.reset(environment, name, session.principal_id, request.request_id)
      if unavailable then
         return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      end

      return respond.json(200, state, nil)
   end

   local body = json_body.object()
   local raw_enabled = body ~= nil and body["enabled"] or nil
   if not (raw_enabled is boolean) then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local enabled = raw_enabled as boolean
   local percentage, pct_ok = admin_guard.optional_integer(body, "percentage", 0, 100)
   local principals, principals_ok = admin_guard.optional_principals(body)
   local roles, roles_ok = admin_guard.optional_roles(body)
   local variant, variant_ok = admin_guard.optional_variant(body)
   local raw_min_ver = body["minAppVersion"]
   if raw_min_ver ~= nil and not (raw_min_ver is string) then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local min_ver, min_ver_ok = optional_min_app_version(raw_min_ver is string and raw_min_ver or nil)
   local ttl_seconds, ttl_ok = admin_guard.optional_integer(body, "ttlSeconds", MIN_TTL_SECONDS, MAX_TTL_SECONDS)
   local reason, reason_ok = admin_guard.optional_reason(body)
   if not pct_ok or not principals_ok or not roles_ok or not variant_ok or not min_ver_ok or not ttl_ok
      or not reason_ok then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local updated, unavailable = flags.update(
      environment,
      name,
      session.principal_id,
      enabled,
      variant,
      percentage,
      principals,
      roles,
      min_ver,
      ttl_seconds,
      reason,
      request.request_id
   )
   if unavailable then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   respond.json(200, updated, nil)
end

return flag_endpoint
