local api_path = require("http.api_path")
local canaries = require("http.canaries")
local context = require("http.context")
local forward_headers = require("http.forward_headers")
local json_body = require("http.json_body")
local metrics = require("adapters.metrics")
local redis_store = require("adapters.redis_store")
local respond = require("http.respond")
local session_use = require("http.session_use")
local sessions = require("http.sessions")
local settings = require("http.settings")
local turnstile = require("http.turnstile")
local upstream_relay = require("http.upstream_relay")
local waiting_room = require("http.waiting_room")
local type RequestContext = require("types.request_context")
local type Session = require("types.session")

local record forward
end

local BODY_METHODS: {string: boolean} = { ["POST"] = true, ["PUT"] = true, ["PATCH"] = true, ["DELETE"] = true }

local function relay(request: RequestContext, path: string, session: Session)
   local body: string = nil
   if BODY_METHODS[request.method] then
      body = json_body.raw()
      if body == nil then
         return respond.error("PAYLOAD_TOO_LARGE", request.request_id, nil)
      end
   end

   local environment = settings.current.environment
   if request.method == "POST" and string.lower(path) == "/api/v1/orders/checkout" then
      if not turnstile.enforce(environment, "checkout", "/bff/api/v1/orders/checkout", request, body) then
         return
      end

      if not waiting_room.enforce(environment, session.principal_id, "/bff/api/v1/orders/checkout", request) then
         return
      end
   end

   local service = api_path.service_of(path)
   local decision = canaries.evaluate(environment, service, session.principal_id)
   local experiment = decision.header_value
   if experiment ~= nil then
      metrics.decision("canary", decision.is_canary and "canary" or "control")
   end

   local base = environment.api_upstream
   local dependency = "api"
   local client: string = nil
   local face: string = nil
   if api_path.is_identity(path) then
      if decision.is_canary and environment.identity_canary_url ~= nil then
         base = environment.identity_canary_url
      else
         base = environment.identity_url
      end
      dependency = "identity"
      client = request.app.client

      if api_path.needs_face(path) then
         face = context.face_origin(request)
      end
   end

   local headers = forward_headers.upstream(
      request.headers,
      request,
      session.access_token,
      client,
      face,
      experiment
   )
   upstream_relay.send(request.request_id, request.method, base, path, dependency, body, headers)
end

function forward.serve(request: RequestContext)
   local path = api_path.upstream(ngx.var.uri)
   if path == nil or api_path.is_refused(path) then
      return respond.error("NOT_FOUND", request.request_id, nil)
   end

   local client = sessions.open()
   if client == nil then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   local session = session_use.usable(client, request)
   redis_store.release(client)

   if session ~= nil then
      relay(request, path, session)
   end
end

return forward
