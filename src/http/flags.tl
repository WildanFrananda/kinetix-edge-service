local app_version = require("http.app_version")
local clock = require("adapters.clock")
local digest = require("adapters.digest")
local flag_store = require("adapters.flag_store")
local flags_config = require("config.flags")
local logger = require("adapters.logger")
local principal = require("http.principal")
local rollout = require("http.rollout")
local type Environment = require("types.environment")
local type EvaluatedFlag = require("types.evaluated_flag")
local type FlagRule = require("types.flag_rule")
local type FlagState = require("types.flag_state")

local record flags
end

local DEFAULT_TTL_SECONDS = 86400

local function default_state(rule: FlagRule): FlagState
   return {
      name = rule.name,
      enabled = rule.default_enabled,
      variant = rule.default_variant,
      percentage = rule.default_percentage,
      principals = {},
      roles = rule.default_roles,
      minAppVersion = "",
      reason = "",
      updatedAt = "",
      updatedBy = "",
      expiresAt = "",
   }
end

function flags.is_known(name: string): boolean
   return flags_config.find(name) ~= nil
end

local function matches_role(allowed_roles: {string}, role: string): boolean
   if allowed_roles == nil or #allowed_roles == 0 then
      return true
   end

   local lower_role = (role ~= nil and role ~= "") and string.lower(role) or "anonymous"
   local principal_class = principal.class_of_role(role)
   return rollout.contains(allowed_roles, lower_role) or rollout.contains(allowed_roles, principal_class)
end

function flags.evaluate_state(
   rule: FlagRule,
   state: FlagState,
   subject: string,
   role: string,
   client_app_version: string
): EvaluatedFlag
   local effective = state or default_state(rule)
   local off_variant = rule.default_variant
   local active_variant = effective.variant ~= "" and effective.variant or "on"

   if not effective.enabled then
      return { enabled = false, variant = off_variant }
   end

   if effective.minAppVersion ~= "" then
      local cmp = app_version.compare(client_app_version or "", effective.minAppVersion)
      if cmp == nil or cmp < 0 then
         return { enabled = false, variant = off_variant }
      end
   end

   if rollout.contains(effective.principals, subject) then
      return { enabled = true, variant = active_variant }
   end

   if not matches_role(effective.roles, role) then
      return { enabled = false, variant = off_variant }
   end

   if not rollout.matches_percentage("flag", rule.name, subject, effective.percentage) then
      return { enabled = false, variant = off_variant }
   end

   return { enabled = true, variant = active_variant }
end

function flags.evaluate_all(
   environment: Environment,
   subject: string,
   role: string,
   client_app_version: string
): {string: EvaluatedFlag}, boolean
   local states, unavailable = flag_store.read_all(environment, flags_config.names)
   if unavailable then
      return nil, true
   end

   local evaluated: {string: EvaluatedFlag} = {}
   for _, name in ipairs(flags_config.names) do
      local rule = flags_config.find(name)
      evaluated[name] = flags.evaluate_state(rule, states[name], subject, role, client_app_version)
   end

   return evaluated, false
end

function flags.get_state(environment: Environment, name: string): FlagState, boolean
   local rule = flags_config.find(name)
   if rule == nil then
      return nil, false
   end

   local state, unavailable = flag_store.read(environment, rule.name)
   if unavailable then
      return nil, true
   end

   return state or default_state(rule), false
end

function flags.list(environment: Environment): {FlagState}, boolean
   local states, unavailable = flag_store.read_all(environment, flags_config.names)
   if unavailable then
      return nil, true
   end

   local items: {FlagState} = {}
   for _, name in ipairs(flags_config.names) do
      local rule = flags_config.find(name)
      table.insert(items, states[name] or default_state(rule))
   end

   return items, false
end

function flags.update(
   environment: Environment,
   name: string,
   actor_principal_id: string,
   enabled: boolean,
   variant: string,
   percentage: integer,
   principals: {string},
   roles: {string},
   min_app_version: string,
   ttl_seconds: integer,
   reason: string,
   request_id: string
): FlagState, boolean
   local rule = flags_config.find(name)
   if rule == nil then
      return nil, false
   end

   local now_ms = clock.now_ms()
   local now_iso = clock.iso8601(now_ms)
   local actor_tag = digest.sha256_hex(actor_principal_id or "")

   local ttl = ttl_seconds or DEFAULT_TTL_SECONDS
   local chosen_variant = (variant ~= nil and variant ~= "") and variant or (enabled and "on" or rule.default_variant)
   local chosen_pct = percentage ~= nil and percentage or (enabled and 100 or 0)
   local chosen_principals = principals or {}
   local chosen_roles = roles or rule.default_roles
   local expires_iso = clock.iso8601(now_ms + ttl * 1000)

   local state: FlagState = {
      name = rule.name,
      enabled = enabled,
      variant = chosen_variant,
      percentage = chosen_pct,
      principals = chosen_principals,
      roles = chosen_roles,
      minAppVersion = min_app_version or "",
      reason = reason or "",
      updatedAt = now_iso,
      updatedBy = actor_tag,
      expiresAt = expires_iso,
   }

   local saved = flag_store.save(environment, state, ttl)
   if not saved then
      return nil, true
   end

   logger.info(
      "flag_audit",
      {
         action = enabled and "enable" or "disable",
         flag = rule.name,
         actor = actor_tag,
         percentage = chosen_pct,
         principals_count = #chosen_principals,
         ttl_seconds = ttl,
         request_id = request_id,
      }
   )
   return state, false
end

function flags.reset(
   environment: Environment,
   name: string,
   actor_principal_id: string,
   request_id: string
): FlagState, boolean
   local rule = flags_config.find(name)
   if rule == nil then
      return nil, false
   end

   local removed = flag_store.clear(environment, rule.name)
   if not removed then
      return nil, true
   end

   local now_iso = clock.iso8601(clock.now_ms())
   local actor_tag = digest.sha256_hex(actor_principal_id or "")
   logger.info(
      "flag_audit",
      {
         action = "reset",
         flag = rule.name,
         actor = actor_tag,
         request_id = request_id,
      }
   )
   local reset_state = default_state(rule)
   reset_state.updatedAt = now_iso
   reset_state.updatedBy = actor_tag
   return reset_state, false
end

return flags
