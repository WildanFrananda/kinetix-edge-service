local cjson = require("cjson.safe")
local metrics = require("adapters.metrics")
local redis = require("resty.redis")
local redis_store = require("adapters.redis_store")
local type Environment = require("types.environment")

local record json_config_store
end

function json_config_store.read_raw(environment: Environment, key: string): string, boolean
   local client = redis_store.open(environment)
   if client == nil then
      metrics.dependency_failed("redis")
      return nil, true
   end

   local raw, failure = redis_store.read(client, key)
   if failure ~= nil then
      metrics.dependency_failed("redis")
      return nil, true
   end

   redis_store.release(client)
   return raw, false
end

function json_config_store.read_many(environment: Environment, keys: {string}): {string: string}, boolean
   local client = redis_store.open(environment)
   if client == nil then
      metrics.dependency_failed("redis")
      return nil, true
   end

   local out: {string: string} = {}
   for _, key in ipairs(keys) do
      local raw, failure = redis_store.read(client, key)
      if failure ~= nil then
         metrics.dependency_failed("redis")
         return nil, true
      end

      if raw ~= nil and raw ~= "" then
         out[key] = raw
      end
   end

   redis_store.release(client)
   return out, false
end

function json_config_store.write_doc(
   environment: Environment,
   key: string,
   encoded: string,
   ttl_seconds: integer
): boolean
   if encoded == nil then
      return false
   end

   local client = redis_store.open(environment)
   if client == nil then
      metrics.dependency_failed("redis")
      return false
   end

   local ok, failure = redis_store.write_px(client, key, encoded, ttl_seconds * 1000)
   if not ok or failure ~= nil then
      metrics.dependency_failed("redis")
      return false
   end

   redis_store.release(client)
   return true
end

function json_config_store.delete(environment: Environment, key: string): boolean
   local client = redis_store.open(environment)
   if client == nil then
      metrics.dependency_failed("redis")
      return false
   end

   local ok = redis_store.delete(client, { key })
   if not ok then
      metrics.dependency_failed("redis")
      return false
   end

   redis_store.release(client)
   return true
end

function json_config_store.decode_string_array(raw: cjson.Field): {string}
   local out: {string} = {}
   if not (raw is cjson.Object) then
      return out
   end

   local items = raw as {cjson.Leaf}
   for _, item in ipairs(items) do
      if item is string and item ~= "" then
         table.insert(out, item)
      end
   end

   return out
end

function json_config_store.read_with_client(client: redis.Client, key: string): string, boolean
   local raw, failure = redis_store.read(client, key)
   if failure ~= nil then
      metrics.dependency_failed("redis")
      return nil, true
   end

   return raw, false
end

return json_config_store
