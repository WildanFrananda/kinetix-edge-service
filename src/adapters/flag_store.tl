local cjson = require("cjson.safe")
local json_config_store = require("adapters.json_config_store")
local type Environment = require("types.environment")
local type FlagState = require("types.flag_state")

local record flag_store
end

local KEY_PREFIX = "edge:flag:"

function flag_store.key_of(name: string): string
   return KEY_PREFIX .. name
end

function flag_store.decode(raw: string): FlagState
   if raw == nil or raw == "" then
      return nil
   end

   local decoded = cjson.decode(raw)
   if not (decoded is cjson.Document) then
      return nil
   end

   local name = decoded["name"]
   local enabled = decoded["enabled"]
   local percentage = decoded["percentage"]
   if not (name is string) or not (enabled is boolean) or not (percentage is number) then
      return nil
   end

   local variant = decoded["variant"]
   local min_app_version = decoded["minAppVersion"]
   local reason = decoded["reason"]
   local updated_at = decoded["updatedAt"]
   local updated_by = decoded["updatedBy"]
   local expires_at = decoded["expiresAt"]

   return {
      name = name,
      enabled = enabled,
      variant = variant is string and variant or "",
      percentage = math.floor(percentage),
      principals = json_config_store.decode_string_array(decoded["principals"]),
      roles = json_config_store.decode_string_array(decoded["roles"]),
      minAppVersion = min_app_version is string and min_app_version or "",
      reason = reason is string and reason or "",
      updatedAt = updated_at is string and updated_at or "",
      updatedBy = updated_by is string and updated_by or "",
      expiresAt = expires_at is string and expires_at or "",
   }
end

function flag_store.read(environment: Environment, name: string): FlagState, boolean
   local raw, unavailable = json_config_store.read_raw(environment, flag_store.key_of(name))
   if unavailable then
      return nil, true
   end

   return flag_store.decode(raw), false
end

function flag_store.read_all(environment: Environment, names: {string}): {string: FlagState}, boolean
   local keys: {string} = {}
   for _, name in ipairs(names) do
      table.insert(keys, flag_store.key_of(name))
   end

   local raws, unavailable = json_config_store.read_many(environment, keys)
   if unavailable then
      return nil, true
   end

   local out: {string: FlagState} = {}
   for _, name in ipairs(names) do
      local state = flag_store.decode(raws[flag_store.key_of(name)])
      if state ~= nil then
         out[name] = state
      end
   end

   return out, false
end

function flag_store.save(environment: Environment, state: FlagState, ttl_seconds: integer): boolean
   return json_config_store.write_doc(
      environment,
      flag_store.key_of(state.name),
      cjson.encode(state),
      ttl_seconds
   )
end

function flag_store.clear(environment: Environment, name: string): boolean
   return json_config_store.delete(environment, flag_store.key_of(name))
end

return flag_store
