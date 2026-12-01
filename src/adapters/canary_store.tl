local cjson = require("cjson.safe")
local json_config_store = require("adapters.json_config_store")
local type CanaryState = require("types.canary_state")
local type Environment = require("types.environment")

local record canary_store
end

local KEY_PREFIX = "edge:canary:"

function canary_store.key_of(service: string): string
   return KEY_PREFIX .. service
end

function canary_store.decode(raw: string): CanaryState
   if raw == nil or raw == "" then
      return nil
   end

   local decoded = cjson.decode(raw)
   if not (decoded is cjson.Document) then
      return nil
   end

   local service = decoded["service"]
   local enabled = decoded["enabled"]
   local percentage = decoded["percentage"]
   if not (service is string) or not (enabled is boolean) or not (percentage is number) then
      return nil
   end

   local variant = decoded["variant"]
   local reason = decoded["reason"]
   local updated_at = decoded["updatedAt"]
   local updated_by = decoded["updatedBy"]
   local expires_at = decoded["expiresAt"]

   return {
      service = service,
      enabled = enabled,
      percentage = math.floor(percentage),
      principals = json_config_store.decode_string_array(decoded["principals"]),
      variant = variant is string and variant or "canary",
      reason = reason is string and reason or "",
      updatedAt = updated_at is string and updated_at or "",
      updatedBy = updated_by is string and updated_by or "",
      expiresAt = expires_at is string and expires_at or "",
   }
end

function canary_store.read(environment: Environment, service: string): CanaryState, boolean
   local raw, unavailable = json_config_store.read_raw(environment, canary_store.key_of(service))
   if unavailable then
      return nil, true
   end

   return canary_store.decode(raw), false
end

function canary_store.read_all(environment: Environment, services: {string}): {string: CanaryState}, boolean
   local keys: {string} = {}
   for _, service in ipairs(services) do
      table.insert(keys, canary_store.key_of(service))
   end

   local raws, unavailable = json_config_store.read_many(environment, keys)
   if unavailable then
      return nil, true
   end

   local out: {string: CanaryState} = {}
   for _, service in ipairs(services) do
      local state = canary_store.decode(raws[canary_store.key_of(service)])
      if state ~= nil then
         out[service] = state
      end
   end

   return out, false
end

function canary_store.save(environment: Environment, state: CanaryState, ttl_seconds: integer): boolean
   return json_config_store.write_doc(
      environment,
      canary_store.key_of(state.service),
      cjson.encode(state),
      ttl_seconds
   )
end

function canary_store.clear(environment: Environment, service: string): boolean
   return json_config_store.delete(environment, canary_store.key_of(service))
end

return canary_store
