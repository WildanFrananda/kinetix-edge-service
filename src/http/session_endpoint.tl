local clock = require("adapters.clock")
local cookies = require("http.cookies")
local errors = require("http.errors")
local lifetimes = require("http.lifetimes")
local logger = require("adapters.logger")
local metrics = require("adapters.metrics")
local rate_limiter = require("http.rate_limiter")
local redis_store = require("adapters.redis_store")
local respond = require("http.respond")
local sessions = require("http.sessions")
local settings = require("http.settings")
local sign_in = require("http.sign_in")
local type PrincipalClaims = require("types.principal_claims")
local type PrincipalClass = require("types.principal_class")
local type RequestContext = require("types.request_context")
local type Session = require("types.session")
local type SessionView = require("types.session_view")

local record session_endpoint
end

local function class_of(role: string): PrincipalClass
   if role == "seller" or role == "merchant" then
      return "seller"
   end

   if role == "admin" or role == "staff" then
      return "admin"
   end

   if role == "courier" or role == "driver" then
      return "courier"
   end

   return "buyer"
end

local function view_of(request: RequestContext, session: Session): SessionView
   return {
      authenticated = true,
      role = session.role,
      principalId = session.principal_id,
      expiresAt = clock.iso8601(lifetimes.ends_at(request.app, session)),
   }
end

local function refresh_refused(request: RequestContext, code: string)
   if code == "SESSION_ENDED" or code == "ROLE_REFUSED" then
      respond.error(code, request.request_id, { cookies.expired(cookies.session_name) })
   else
      respond.error(code, request.request_id, nil)
   end
end

function session_endpoint.serve(request: RequestContext)
   local client = sessions.open()
   if client == nil then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   local value = sign_in.session_cookie(request)
   local found = sessions.lookup(client, request, value)
   redis_store.release(client)

   if found.state == "unavailable" then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   if found.state ~= "found" then
      local set_cookies: {string} = {}
      if value ~= nil then
         table.insert(set_cookies, cookies.expired(cookies.session_name))
      end

      return respond.json(200, { authenticated = false }, set_cookies)
   end

   ngx.var.edge_session_tag = sessions.tag_of(value)

   respond.json(200, view_of(request, found.session), nil)
end

function session_endpoint.refresh(request: RequestContext)
   local client = sessions.open()
   if client == nil then
      return respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
   end

   local value = sign_in.session_cookie(request)
   local found = sessions.lookup(client, request, value)
   if found.state == "unavailable" then
      redis_store.release(client)
      return refresh_refused(request, "SESSION_STORE_UNAVAILABLE")
   end

   if found.state ~= "found" then
      redis_store.release(client)
      if value == nil then
         return refresh_refused(request, "SESSION_REQUIRED")
      end

      return refresh_refused(request, "SESSION_ENDED")
   end

   ngx.var.edge_session_tag = sessions.tag_of(value)

   local claims: PrincipalClaims = {
      has_bearer = false,
      valid_shape = true,
      sub = found.session.principal_id,
      role = found.session.role,
      token_use = "access",
      audience_ok = true,
      principal_class = class_of(found.session.role),
   }
   local rl = rate_limiter.evaluate_group(
      settings.current.environment,
      "session_refresh",
      request,
      claims,
      nil
   )
   if not rl.ok then
      redis_store.release(client)
      if rl.unavailable then
         return respond.error(rl.error_code, request.request_id, nil)
      end

      metrics.decision("rate_limit", rl.reason)
      logger.info(
         "rate_limited",
         {
            route = "/bff/session/refresh",
            reason = rl.reason,
            app = request.app.name,
            request_id = request.request_id,
         }
      )
      return respond.edge_error(
         errors.catalogue["TOO_MANY_REQUESTS"],
         request.request_id,
         nil,
         rl.retry_after
      )
   end

   local touched = sessions.touch(client, request, found)
   if touched == "ended" then
      redis_store.release(client)
      return refresh_refused(request, "SESSION_ENDED")
   end

   if touched ~= "found" then
      redis_store.release(client)
      return refresh_refused(request, "SESSION_STORE_UNAVAILABLE")
   end

   local result = sessions.force_refresh(client, request, found)
   redis_store.release(client)

   if result.outcome == "renewed" then
      return respond.json(200, view_of(request, result.session), nil)
   end

   if result.outcome == "refused" then
      return refresh_refused(request, "SESSION_ENDED")
   end

   if result.outcome == "role_refused" then
      return refresh_refused(request, "ROLE_REFUSED")
   end

   if result.outcome == "store_unavailable" then
      return refresh_refused(request, "SESSION_STORE_UNAVAILABLE")
   end

   refresh_refused(request, "IDENTITY_UNAVAILABLE")
end

return session_endpoint
