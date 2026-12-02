local cjson = require("cjson.safe")
local json_config_store = require("adapters.json_config_store")
local metrics = require("adapters.metrics")
local redis = require("resty.redis")
local redis_store = require("adapters.redis_store")
local type Environment = require("types.environment")
local type WaitingRoomResult = require("types.waiting_room_result")
local type WaitingRoomState = require("types.waiting_room_state")

local record waiting_room_store
end

local CONFIG_KEY = "edge:wr:config"
local QUEUE_KEY = "edge:wr:queue"
local ADMITTED_KEY = "edge:wr:admitted"
local PASS_PREFIX = "edge:wr:pass:"
local WINDOW_MS = 60000
local ADMITTED_KEY_TTL_MS = 65000

local function pass_key(subject: string): string
   return PASS_PREFIX .. subject
end

local function reply_integer(reply: redis.Reply): integer
   if not reply then
      return nil
   end

   local raw = tostring(reply)
   if string.match(raw, "^%d+$") == nil then
      return nil
   end

   local parsed = tonumber(raw)
   if parsed == nil then
      return nil
   end

   return math.floor(parsed)
end

local function all_replies_ok(replies: redis.Replies, expected_count: integer): boolean
   if replies == nil or #replies ~= expected_count then
      return false
   end

   for _, item in ipairs(replies) do
      if not item then
         return false
      end

      if item ~= "OK" and reply_integer(item) == nil then
         return false
      end
   end

   return true
end

function waiting_room_store.decode_config(raw: string): WaitingRoomState
   if raw == nil or raw == "" then
      return nil
   end

   local decoded = cjson.decode(raw)
   if not (decoded is cjson.Document) then
      return nil
   end

   local enabled = decoded["enabled"]
   local rate = decoded["ratePerMinute"]
   local queue_ttl = decoded["queueTtlSeconds"]
   local pass_ttl = decoded["admissionTtlSeconds"]
   if not (enabled is boolean) or not (rate is number) then
      return nil
   end

   local reason = decoded["reason"]
   local updated_at = decoded["updatedAt"]
   local updated_by = decoded["updatedBy"]
   local expires_at = decoded["expiresAt"]

   return {
      enabled = enabled,
      ratePerMinute = math.floor(rate),
      queueTtlSeconds = queue_ttl is number and math.floor(queue_ttl) or 300,
      admissionTtlSeconds = pass_ttl is number and math.floor(pass_ttl) or 120,
      reason = reason is string and reason or "",
      updatedAt = updated_at is string and updated_at or "",
      updatedBy = updated_by is string and updated_by or "",
      expiresAt = expires_at is string and expires_at or "",
   }
end

function waiting_room_store.read_config(environment: Environment): WaitingRoomState, boolean
   local raw, unavailable = json_config_store.read_raw(environment, CONFIG_KEY)
   if unavailable then
      return nil, true
   end

   return waiting_room_store.decode_config(raw), false
end

function waiting_room_store.save_config(
   environment: Environment,
   state: WaitingRoomState,
   ttl_seconds: integer
): boolean
   return json_config_store.write_doc(environment, CONFIG_KEY, cjson.encode(state), ttl_seconds)
end

function waiting_room_store.clear(environment: Environment): boolean
   local client = redis_store.open(environment)
   if client == nil then
      metrics.dependency_failed("redis")
      return false
   end

   local ok = redis_store.delete(client, { CONFIG_KEY, QUEUE_KEY, ADMITTED_KEY })
   if not ok then
      metrics.dependency_failed("redis")
      return false
   end

   redis_store.release(client)
   return true
end

local function fail_redis(client: redis.Client): WaitingRoomResult
   redis_store.discard(client)
   metrics.dependency_failed("redis")
   return { active = true, admitted = false, unavailable = true }
end

local function admit_buyer(
   client: redis.Client,
   subject: string,
   now_ms: integer,
   admission_ttl_ms: integer,
   total_before: integer
): WaitingRoomResult
   local opened = client:multi()
   if not opened then
      return fail_redis(client)
   end

   client:zrem(QUEUE_KEY, subject)
   client:zadd(ADMITTED_KEY, now_ms, subject .. ":" .. tostring(now_ms))
   client:pexpire(ADMITTED_KEY, ADMITTED_KEY_TTL_MS)
   client:set(pass_key(subject), "1", "PX", tostring(admission_ttl_ms))

   local results, failure = client:exec()
   if failure ~= nil or not all_replies_ok(results, 4) then
      return fail_redis(client)
   end

   redis_store.release(client)
   return {
      active = true,
      admitted = true,
      unavailable = false,
      position = 0,
      ahead = 0,
      total_queued = math.max(0, total_before - 1),
      poll_after_seconds = 0,
      expires_in_seconds = math.floor(admission_ttl_ms / 1000),
   }
end

function waiting_room_store.evaluate(
   environment: Environment,
   subject: string,
   now_ms: integer
): WaitingRoomResult
   local client = redis_store.open(environment)
   if client == nil then
      metrics.dependency_failed("redis")
      return { active = true, admitted = false, unavailable = true }
   end

   local raw_cfg, cfg_err = redis_store.read(client, CONFIG_KEY)
   if cfg_err ~= nil then
      return fail_redis(client)
   end

   local cfg = waiting_room_store.decode_config(raw_cfg)
   if cfg == nil or not cfg.enabled then
      redis_store.release(client)
      return { active = false, admitted = true, unavailable = false }
   end

   local pass_raw, pass_err = redis_store.read(client, pass_key(subject))
   if pass_err ~= nil then
      return fail_redis(client)
   end

   if pass_raw == "1" then
      redis_store.release(client)
      return {
         active = true,
         admitted = true,
         unavailable = false,
         position = 0,
         ahead = 0,
         total_queued = 0,
         poll_after_seconds = 0,
         expires_in_seconds = cfg.admissionTtlSeconds,
      }
   end

   local queue_ttl_ms = cfg.queueTtlSeconds * 1000
   local admission_ttl_ms = cfg.admissionTtlSeconds * 1000
   local admitted_cutoff = tostring(now_ms - WINDOW_MS)
   local queue_cutoff = tostring(now_ms - queue_ttl_ms)

   local opened = client:multi()
   if not opened then
      return fail_redis(client)
   end

   client:zremrangebyscore(ADMITTED_KEY, "-inf", admitted_cutoff)
   client:zremrangebyscore(QUEUE_KEY, "-inf", queue_cutoff)
   client:zadd(QUEUE_KEY, "NX", tostring(now_ms), subject)
   client:pexpire(QUEUE_KEY, queue_ttl_ms)
   client:zcard(ADMITTED_KEY)
   client:zrank(QUEUE_KEY, subject)
   client:zcard(QUEUE_KEY)

   local results, failure = client:exec()
   if failure ~= nil or not all_replies_ok(results, 7) then
      return fail_redis(client)
   end

   local used = reply_integer(results[5]) or cfg.ratePerMinute
   local rank = reply_integer(results[6]) or 0
   local total = reply_integer(results[7]) or 1
   local remaining = math.max(0, cfg.ratePerMinute - used)

   if remaining > 0 and rank < remaining then
      return admit_buyer(client, subject, now_ms, admission_ttl_ms, total)
   end

   redis_store.release(client)
   local poll_after = math.max(1, math.min(30, math.ceil((rank + 1) * 60 / cfg.ratePerMinute)))
   return {
      active = true,
      admitted = false,
      unavailable = false,
      position = rank + 1,
      ahead = rank,
      total_queued = total,
      poll_after_seconds = poll_after,
      expires_in_seconds = 0,
   }
end

return waiting_room_store
