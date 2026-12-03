local admin_guard = require("http.admin_guard")
local api_auth = require("config.api_auth")
local context = require("http.context")
local json_body = require("http.json_body")
local metrics = require("adapters.metrics")
local principal = require("http.principal")
local redis_store = require("adapters.redis_store")
local respond = require("http.respond")
local session_use = require("http.session_use")
local sessions = require("http.sessions")
local settings = require("http.settings")
local waiting_room = require("http.waiting_room")
local type RequestContext = require("types.request_context")
local type WaitingRoomResult = require("types.waiting_room_result")

local record waiting_room_endpoint
end

local MIN_RATE = 1
local MAX_RATE = 10000
local MIN_QUEUE_TTL = 30
local MAX_QUEUE_TTL = 1800
local MIN_ADMISSION_TTL = 30
local MAX_ADMISSION_TTL = 900
local MIN_TTL_SECONDS = 60
local MAX_TTL_SECONDS = 604800

local function respond_poll(request_id: string, result: WaitingRoomResult)
   if result.unavailable then
      return respond.error("SESSION_STORE_UNAVAILABLE", request_id, nil)
   end

   respond.json(
      200,
      {
         active = result.active,
         admitted = result.admitted,
         position = result.position,
         ahead = result.ahead,
         totalQueued = result.total_queued,
         pollAfterSeconds = result.poll_after_seconds,
         expiresInSeconds = result.expires_in_seconds,
      },
      nil
   )
end

function waiting_room_endpoint.serve_public(request: RequestContext)
   local authorization = context.single(request.headers, "authorization")
   local claims = principal.inspect(authorization, api_auth.expected_audience)
   ngx.var.edge_principal_class = claims.principal_class

   if not claims.has_bearer
      or not claims.valid_shape
      or claims.sub == nil
      or claims.sub == ""
      or claims.token_use ~= "access"
      or not claims.audience_ok
   then
      metrics.decision("auth", "token_required")
      return respond.error("TOKEN_REQUIRED", request.request_id, nil)
   end

   local result = waiting_room.evaluate(settings.current.environment, claims.sub)
   respond_poll(request.request_id, result)
end

function waiting_room_endpoint.serve_session(request: RequestContext)
   local client = sessions.open()
   if client == nil then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   local session = session_use.usable(client, request)
   redis_store.release(client)
   if session == nil then
      return
   end

   local result = waiting_room.evaluate(settings.current.environment, session.principal_id)
   respond_poll(request.request_id, result)
end

function waiting_room_endpoint.serve_admin(request: RequestContext)
   local client, session = admin_guard.open_admin_session(request)
   if session == nil then
      return
   end

   redis_store.release(client)
   local environment = settings.current.environment

   if request.method == "GET" then
      local state, unavailable = waiting_room.get_state(environment)
      if unavailable then
         return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      end

      return respond.json(200, state, nil)
   end

   if request.method == "DELETE" then
      local state, unavailable = waiting_room.update(
         environment,
         session.principal_id,
         false,
         nil,
         nil,
         nil,
         nil,
         nil,
         request.request_id
      )
      if unavailable then
         return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      end

      return respond.json(200, state, nil)
   end

   local body = json_body.object()
   local enabled, enabled_ok = admin_guard.required_boolean(body, "enabled")
   if not enabled_ok then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local rate, rate_ok = admin_guard.optional_integer(body, "ratePerMinute", MIN_RATE, MAX_RATE)
   local queue_ttl, queue_ok = admin_guard.optional_integer(body, "queueTtlSeconds", MIN_QUEUE_TTL, MAX_QUEUE_TTL)
   local pass_ttl, pass_ok = admin_guard.optional_integer(
      body,
      "admissionTtlSeconds",
      MIN_ADMISSION_TTL,
      MAX_ADMISSION_TTL
   )
   local ttl_seconds, ttl_ok = admin_guard.optional_integer(body, "ttlSeconds", MIN_TTL_SECONDS, MAX_TTL_SECONDS)
   local reason, reason_ok = admin_guard.optional_reason(body)
   if not rate_ok or not queue_ok or not pass_ok or not ttl_ok or not reason_ok then
      return respond.error("INVALID_REQUEST", request.request_id, nil)
   end

   local updated, unavailable = waiting_room.update(
      environment,
      session.principal_id,
      enabled,
      rate,
      queue_ttl,
      pass_ttl,
      ttl_seconds,
      reason,
      request.request_id
   )
   if unavailable then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   respond.json(200, updated, nil)
end

return waiting_room_endpoint
