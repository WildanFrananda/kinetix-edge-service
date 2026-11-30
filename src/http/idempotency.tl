local clock = require("adapters.clock")
local context = require("http.context")
local digest = require("adapters.digest")
local idempotency_store = require("adapters.idempotency_store")
local timing = require("config.timing")
local type ApiRouteRule = require("types.api_route_rule")
local type Environment = require("types.environment")
local type IdempotencyClaim = require("types.idempotency_claim")
local type PrincipalClaims = require("types.principal_claims")
local type RequestContext = require("types.request_context")

local record idempotency
   type AcquireFn = function(Environment, string, integer): boolean, boolean, string
   type ReleaseFn = function(Environment, string, string)
end

local IDEM_PREFIX = "edge:idem:"
local RELEASE_GUARD_MS = 5000

local function trimmed(value: string): string
   return (string.gsub(value, "^%s*(.-)%s*$", "%1"))
end

function idempotency.key_for(route_name: string, subject: string, raw_key: string): string
   local clean_key = trimmed(raw_key)

   return IDEM_PREFIX .. digest.sha256_hex(subject .. "\n" .. route_name .. "\n" .. clean_key)
end

function idempotency.acquire_with(
   acquire_fn: idempotency.AcquireFn,
   environment: Environment,
   rule: ApiRouteRule,
   request: RequestContext,
   claims: PrincipalClaims
): IdempotencyClaim
   local raw_key = context.single(request.headers, "idempotency-key")
   if raw_key == nil or trimmed(raw_key) == "" then
      return { ok = false, unavailable = false }
   end

   local subject = claims ~= nil and claims.sub ~= nil and claims.sub ~= ""
      and claims.sub
      or request.client_address
   local key = idempotency.key_for(rule.name, subject, raw_key)
   local acquired, unavailable, owner = acquire_fn(environment, key, timing.idempotency_lock_ms)
   if not acquired then
      return { ok = false, unavailable = unavailable, key = key }
   end

   return { ok = true, unavailable = false, key = key, owner = owner, claimed_at_ms = clock.now_ms() }
end

function idempotency.acquire(
   environment: Environment,
   rule: ApiRouteRule,
   request: RequestContext,
   claims: PrincipalClaims
): IdempotencyClaim
   return idempotency.acquire_with(idempotency_store.acquire, environment, rule, request, claims)
end

function idempotency.release_with(
   release_fn: idempotency.ReleaseFn,
   now_ms: integer,
   environment: Environment,
   claim: IdempotencyClaim
)
   if claim ~= nil and claim.ok and claim.key ~= nil and claim.owner ~= nil then
      if claim.claimed_at_ms ~= nil
         and now_ms - claim.claimed_at_ms >= timing.idempotency_lock_ms - RELEASE_GUARD_MS
      then
         return
      end

      release_fn(environment, claim.key, claim.owner)
   end
end

function idempotency.release(environment: Environment, claim: IdempotencyClaim)
   idempotency.release_with(idempotency_store.release, clock.now_ms(), environment, claim)
end

return idempotency
