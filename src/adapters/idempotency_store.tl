local metrics = require("adapters.metrics")
local redis_store = require("adapters.redis_store")
local secure_random = require("adapters.secure_random")
local type Environment = require("types.environment")

local record idempotency_store
end

function idempotency_store.acquire(
   environment: Environment,
   key: string,
   ttl_ms: integer
): boolean, boolean, string
   local owner = secure_random.hex(16)
   if owner == nil then
      return false, true, nil
   end

   local client = redis_store.open(environment)
   if client == nil then
      metrics.dependency_failed("redis")
      return false, true, nil
   end

   local claimed, failure = redis_store.claim(client, key, owner, ttl_ms)
   if failure ~= nil then
      metrics.dependency_failed("redis")
      return false, true, nil
   end

   redis_store.release(client)

   if not claimed then
      return false, false, nil
   end

   return true, false, owner
end

function idempotency_store.release(environment: Environment, key: string, owner: string)
   local client = redis_store.open(environment)
   if client == nil then
      metrics.dependency_failed("redis")
      return
   end

   local holder, read_failure = redis_store.read(client, key)
   if read_failure ~= nil then
      metrics.dependency_failed("redis")
      return
   end

   if holder == owner then
      local deleted = redis_store.delete(client, { key })
      if not deleted then
         metrics.dependency_failed("redis")
         return
      end
   end

   redis_store.release(client)
end

return idempotency_store
