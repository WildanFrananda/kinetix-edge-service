local cjson = require("cjson.safe")
local json_config_store = require("adapters.json_config_store")
local type Environment = require("types.environment")
local type TurnstileState = require("types.turnstile_state")

local record turnstile_store
end

local CONFIG_KEY = "edge:turnstile:config"

function turnstile_store.key(): string
   return CONFIG_KEY
end

function turnstile_store.decode(raw: string, configured: boolean): TurnstileState
   if raw == nil or raw == "" then
      return nil
   end

   local decoded = cjson.decode(raw)
   if not (decoded is cjson.Document) then
      return nil
   end

   local enabled = decoded["enabled"]
   if not (enabled is boolean) then
      return nil
   end

   local reason = decoded["reason"]
   local updated_at = decoded["updatedAt"]
   local updated_by = decoded["updatedBy"]
   local expires_at = decoded["expiresAt"]

   return {
      configured = configured,
      enabled = enabled,
      routes = json_config_store.decode_string_array(decoded["routes"]),
      reason = reason is string and reason or "",
      updatedAt = updated_at is string and updated_at or "",
      updatedBy = updated_by is string and updated_by or "",
      expiresAt = expires_at is string and expires_at or "",
   }
end

function turnstile_store.read(environment: Environment, configured: boolean): TurnstileState, boolean
   local raw, unavailable = json_config_store.read_raw(environment, CONFIG_KEY)
   if unavailable then
      return nil, true
   end

   return turnstile_store.decode(raw, configured), false
end

function turnstile_store.save(environment: Environment, state: TurnstileState, ttl_seconds: integer): boolean
   return json_config_store.write_doc(environment, CONFIG_KEY, cjson.encode(state), ttl_seconds)
end

function turnstile_store.clear(environment: Environment): boolean
   return json_config_store.delete(environment, CONFIG_KEY)
end

return turnstile_store
