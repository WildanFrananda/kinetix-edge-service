local cjson = require("cjson.safe")
local clock = require("adapters.clock")
local context = require("http.context")
local digest = require("adapters.digest")
local logger = require("adapters.logger")
local metrics = require("adapters.metrics")
local respond = require("http.respond")
local rollout = require("http.rollout")
local turnstile_client = require("adapters.turnstile_client")
local turnstile_store = require("adapters.turnstile_store")
local type Environment = require("types.environment")
local type RequestContext = require("types.request_context")
local type TurnstileCheck = require("types.turnstile_check")
local type TurnstileState = require("types.turnstile_state")
local type http = require("resty.http")

local record turnstile
   known_routes: {string}
end

local DEFAULT_TTL_SECONDS = 86400
local MAX_TOKEN_LEN = 4096

turnstile.known_routes = {
   "login",
   "register",
   "checkout",
}

local function trimmed(value: string): string
   return (string.gsub(value, "^%s*(.-)%s*$", "%1"))
end

function turnstile.is_configured(environment: Environment): boolean
   return environment ~= nil
      and environment.turnstile_verify_url ~= nil
      and environment.turnstile_secret_key ~= nil
      and environment.turnstile_site_key ~= nil
end

function turnstile.default_state(configured: boolean): TurnstileState
   return {
      configured = configured,
      enabled = configured,
      routes = configured and { "login", "register", "checkout" } or {},
      reason = "",
      updatedAt = "",
      updatedBy = "",
      expiresAt = "",
   }
end

local function token_from_body(raw_body: string): string
   if raw_body == nil or raw_body == "" then
      return nil
   end

   local decoded = cjson.decode(raw_body)
   if not (decoded is cjson.Document) then
      return nil
   end

   local candidate = decoded["turnstileToken"]
   if not (candidate is string) then
      candidate = decoded["cf-turnstile-response"]
   end

   if not (candidate is string) then
      return nil
   end

   local clean = trimmed(candidate)
   if clean == "" or #clean > MAX_TOKEN_LEN then
      return nil
   end

   return clean
end

function turnstile.extract_token(headers: {string: http.HeaderValue}, raw_body: string): string
   if headers ~= nil then
      local from_header = context.single(headers, "x-turnstile-token")
      if from_header ~= nil then
         local clean = trimmed(from_header)
         if clean ~= "" and #clean <= MAX_TOKEN_LEN then
            return clean
         end
      end
   end

   return token_from_body(raw_body)
end

function turnstile.check_with(
   configured: boolean,
   state: TurnstileState,
   route_key: string,
   headers: {string: http.HeaderValue},
   raw_body: string,
   verifier: function(string): boolean, boolean
): TurnstileCheck
   if not configured or route_key == nil or route_key == "" then
      return { ok = true, unavailable = false }
   end

   local effective = state or turnstile.default_state(configured)
   if not effective.enabled or not rollout.contains(effective.routes, route_key) then
      return { ok = true, unavailable = false }
   end

   local token = turnstile.extract_token(headers, raw_body)
   if token == nil then
      return {
         ok = false,
         unavailable = false,
         reason = "missing",
         error_code = "BOT_CHALLENGE_REQUIRED",
      }
   end

   local verified, unavailable = verifier(token)
   if unavailable then
      return {
         ok = false,
         unavailable = true,
         reason = "unavailable",
         error_code = "BOT_CHALLENGE_UNAVAILABLE",
      }
   end

   if not verified then
      return {
         ok = false,
         unavailable = false,
         reason = "failed",
         error_code = "BOT_CHALLENGE_FAILED",
      }
   end

   return { ok = true, unavailable = false, reason = "passed" }
end

function turnstile.evaluate(
   environment: Environment,
   route_key: string,
   headers: {string: http.HeaderValue},
   raw_body: string,
   remote_ip: string
): TurnstileCheck
   if not turnstile.is_configured(environment) then
      return { ok = true, unavailable = false }
   end

   local state, state_unavailable = turnstile_store.read(environment, true)
   if state_unavailable then
      return {
         ok = false,
         unavailable = true,
         reason = "unavailable",
         error_code = "SESSION_STORE_UNAVAILABLE",
      }
   end

   return turnstile.check_with(
      true,
      state,
      route_key,
      headers,
      raw_body,
      function(token: string): boolean, boolean
         return turnstile_client.verify(
            environment.turnstile_verify_url,
            environment.turnstile_secret_key,
            token,
            remote_ip
         )
      end
   )
end

function turnstile.challenge_url_for(request: RequestContext): string
   if request ~= nil and request.app ~= nil then
      return "/bff/turnstile/challenge"
   end

   return "/api/v1/edge/turnstile/challenge"
end

function turnstile.enforce(
   environment: Environment,
   route_key: string,
   route_label: string,
   request: RequestContext,
   raw_body: string
): boolean
   if request ~= nil and request.app ~= nil and not request.app.turnstile then
      return true
   end

   local result = turnstile.evaluate(
      environment,
      route_key,
      request.headers,
      raw_body,
      request.client_address
   )
   if not result.ok then
      metrics.decision("turnstile", result.reason)
      logger.info(
         "turnstile_refused",
         { route = route_label, reason = result.reason, request_id = request.request_id }
      )
      if result.error_code == "BOT_CHALLENGE_REQUIRED" or result.error_code == "BOT_CHALLENGE_FAILED" then
         respond.bot_challenge(result.error_code, request.request_id, turnstile.challenge_url_for(request))
      else
         respond.error(result.error_code, request.request_id, nil)
      end
      return false
   end

   if result.reason == "passed" then
      metrics.decision("turnstile", "passed")
   end

   return true
end

function turnstile.get_state(environment: Environment): TurnstileState, boolean
   local configured = turnstile.is_configured(environment)
   local state, unavailable = turnstile_store.read(environment, configured)
   if unavailable then
      return nil, true
   end

   return state or turnstile.default_state(configured), false
end

function turnstile.update(
   environment: Environment,
   actor_principal_id: string,
   enabled: boolean,
   routes: {string},
   ttl_seconds: integer,
   reason: string,
   request_id: string
): TurnstileState, boolean
   local now_ms = clock.now_ms()
   local now_iso = clock.iso8601(now_ms)
   local actor_tag = digest.sha256_hex(actor_principal_id or "")
   local ttl = ttl_seconds or DEFAULT_TTL_SECONDS
   local chosen_routes = routes or { "login", "register", "checkout" }

   local state: TurnstileState = {
      configured = true,
      enabled = enabled,
      routes = chosen_routes,
      reason = reason or "",
      updatedAt = now_iso,
      updatedBy = actor_tag,
      expiresAt = clock.iso8601(now_ms + ttl * 1000),
   }

   local saved = turnstile_store.save(environment, state, ttl)
   if not saved then
      return nil, true
   end

   logger.info(
      "turnstile_audit",
      {
         action = enabled and "enable" or "disable",
         routes_count = #chosen_routes,
         actor = actor_tag,
         ttl_seconds = ttl,
         request_id = request_id,
      }
   )
   return state, false
end

function turnstile.reset(
   environment: Environment,
   actor_principal_id: string,
   request_id: string
): TurnstileState, boolean
   local removed = turnstile_store.clear(environment)
   if not removed then
      return nil, true
   end

   local now_iso = clock.iso8601(clock.now_ms())
   local actor_tag = digest.sha256_hex(actor_principal_id or "")
   logger.info(
      "turnstile_audit",
      {
         action = "reset",
         actor = actor_tag,
         request_id = request_id,
      }
   )
   local reset_state = turnstile.default_state(turnstile.is_configured(environment))
   reset_state.updatedAt = now_iso
   reset_state.updatedBy = actor_tag
   return reset_state, false
end

return turnstile
