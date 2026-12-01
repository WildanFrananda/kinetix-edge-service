local canaries_config = require("config.canaries")
local canary_store = require("adapters.canary_store")
local clock = require("adapters.clock")
local digest = require("adapters.digest")
local logger = require("adapters.logger")
local rollout = require("http.rollout")
local type CanaryDecision = require("types.canary_decision")
local type CanaryRule = require("types.canary_rule")
local type CanaryState = require("types.canary_state")
local type Environment = require("types.environment")

local record canaries
end

local DEFAULT_TTL_SECONDS = 3600

local function default_state(rule: CanaryRule): CanaryState
   return {
      service = rule.service,
      enabled = false,
      percentage = 0,
      principals = {},
      variant = rule.canary_variant,
      reason = "",
      updatedAt = "",
      updatedBy = "",
      expiresAt = "",
   }
end

function canaries.is_known(service: string): boolean
   return canaries_config.find(service) ~= nil
end

function canaries.evaluate_state(rule: CanaryRule, state: CanaryState, subject: string): CanaryDecision
   if rule == nil then
      return {
         service = "",
         is_canary = false,
         variant = "",
      }
   end

   local active = false
   local chosen_variant = rule.default_variant
   local header_value: string = nil
   if state ~= nil and state.enabled then
      if rollout.contains(state.principals, subject) then
         active = true
      elseif rollout.matches_percentage("canary", rule.service, subject, state.percentage) then
         active = true
      end

      if active then
         chosen_variant = (state.variant ~= "" and state.variant) or rule.canary_variant
      end

      header_value = rule.service .. "=" .. chosen_variant
   end

   return {
      service = rule.service,
      is_canary = active,
      variant = chosen_variant,
      header_value = header_value,
   }
end

function canaries.evaluate(environment: Environment, service: string, subject: string): CanaryDecision
   local rule = canaries_config.find(service)
   if rule == nil then
      return {
         service = "",
         is_canary = false,
         variant = "",
      }
   end

   local state, _ = canary_store.read(environment, rule.service)
   return canaries.evaluate_state(rule, state, subject)
end

function canaries.evaluate_all(environment: Environment, subject: string): {string: string}, boolean
   local states, unavailable = canary_store.read_all(environment, canaries_config.services)
   if unavailable then
      return nil, true
   end

   local experiments: {string: string} = {}
   for _, service in ipairs(canaries_config.services) do
      local rule = canaries_config.find(service)
      local decision = canaries.evaluate_state(rule, states[service], subject)
      experiments[service] = decision.variant
   end

   return experiments, false
end

function canaries.get_state(environment: Environment, service: string): CanaryState, boolean
   local rule = canaries_config.find(service)
   if rule == nil then
      return nil, false
   end

   local state, unavailable = canary_store.read(environment, rule.service)
   if unavailable then
      return nil, true
   end

   if state == nil then
      return default_state(rule), false
   end

   return state, false
end

function canaries.list(environment: Environment): {CanaryState}, boolean
   local states, unavailable = canary_store.read_all(environment, canaries_config.services)
   if unavailable then
      return nil, true
   end

   local items: {CanaryState} = {}
   for _, service in ipairs(canaries_config.services) do
      local rule = canaries_config.find(service)
      table.insert(items, states[service] or default_state(rule))
   end

   return items, false
end

function canaries.update(
   environment: Environment,
   service: string,
   actor_principal_id: string,
   enabled: boolean,
   percentage: integer,
   principals: {string},
   variant: string,
   ttl_seconds: integer,
   reason: string,
   request_id: string
): CanaryState, boolean
   local rule = canaries_config.find(service)
   if rule == nil then
      return nil, false
   end

   local now_ms = clock.now_ms()
   local now_iso = clock.iso8601(now_ms)
   local actor_tag = digest.sha256_hex(actor_principal_id or "")

   if not enabled then
      local removed = canary_store.clear(environment, rule.service)
      if not removed then
         return nil, true
      end

      logger.info(
         "canary_audit",
         {
            action = "disable",
            service = rule.service,
            actor = actor_tag,
            request_id = request_id,
         }
      )
      local reset_state = default_state(rule)
      reset_state.updatedAt = now_iso
      reset_state.updatedBy = actor_tag
      return reset_state, false
   end

   local ttl = ttl_seconds or DEFAULT_TTL_SECONDS
   local chosen_pct = percentage or 0
   local chosen_variant = (variant ~= nil and variant ~= "") and variant or rule.canary_variant
   local chosen_principals = principals or {}
   local expires_iso = clock.iso8601(now_ms + ttl * 1000)

   local state: CanaryState = {
      service = rule.service,
      enabled = true,
      percentage = chosen_pct,
      principals = chosen_principals,
      variant = chosen_variant,
      reason = reason or "",
      updatedAt = now_iso,
      updatedBy = actor_tag,
      expiresAt = expires_iso,
   }

   local saved = canary_store.save(environment, state, ttl)
   if not saved then
      return nil, true
   end

   logger.info(
      "canary_audit",
      {
         action = "enable",
         service = rule.service,
         actor = actor_tag,
         percentage = chosen_pct,
         principals_count = #chosen_principals,
         variant = chosen_variant,
         ttl_seconds = ttl,
         request_id = request_id,
      }
   )
   return state, false
end

return canaries
