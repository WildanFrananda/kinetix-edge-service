local clock = require("adapters.clock")
local digest = require("adapters.digest")
local errors = require("http.errors")
local logger = require("adapters.logger")
local metrics = require("adapters.metrics")
local respond = require("http.respond")
local waiting_room_store = require("adapters.waiting_room_store")
local type Environment = require("types.environment")
local type RequestContext = require("types.request_context")
local type WaitingRoomResult = require("types.waiting_room_result")
local type WaitingRoomState = require("types.waiting_room_state")

local record waiting_room
end

local DEFAULT_RATE_PER_MINUTE = 100
local DEFAULT_QUEUE_TTL_SECONDS = 300
local DEFAULT_ADMISSION_TTL_SECONDS = 120
local DEFAULT_TTL_SECONDS = 3600

local function default_state(): WaitingRoomState
   return {
      enabled = false,
      ratePerMinute = DEFAULT_RATE_PER_MINUTE,
      queueTtlSeconds = DEFAULT_QUEUE_TTL_SECONDS,
      admissionTtlSeconds = DEFAULT_ADMISSION_TTL_SECONDS,
      reason = "",
      updatedAt = "",
      updatedBy = "",
      expiresAt = "",
   }
end

function waiting_room.evaluate(environment: Environment, subject: string): WaitingRoomResult
   if subject == nil or subject == "" then
      return { active = false, admitted = true, unavailable = false }
   end

   local result = waiting_room_store.evaluate(environment, subject, clock.now_ms())
   if result.unavailable then
      metrics.decision("waiting_room", "unavailable")
      return result
   end

   if result.active then
      metrics.decision("waiting_room", result.admitted and "admitted" or "queued")
   end

   return result
end

function waiting_room.enforce(
   environment: Environment,
   subject: string,
   route_label: string,
   request: RequestContext
): boolean
   local result = waiting_room.evaluate(environment, subject)
   if result.unavailable then
      respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      return false
   end

   if not result.admitted then
      logger.info(
         "waiting_room_queued",
         {
            route = route_label,
            position = result.position,
            total_queued = result.total_queued,
            request_id = request.request_id,
         }
      )
      respond.waiting_room_queued(errors.catalogue["WAITING_ROOM_QUEUED"], request.request_id, result)
      return false
   end

   return true
end

function waiting_room.get_state(environment: Environment): WaitingRoomState, boolean
   local state, unavailable = waiting_room_store.read_config(environment)
   if unavailable then
      return nil, true
   end

   return state or default_state(), false
end

function waiting_room.update(
   environment: Environment,
   actor_principal_id: string,
   enabled: boolean,
   rate_per_minute: integer,
   queue_ttl_seconds: integer,
   admission_ttl_seconds: integer,
   ttl_seconds: integer,
   reason: string,
   request_id: string
): WaitingRoomState, boolean
   local now_ms = clock.now_ms()
   local now_iso = clock.iso8601(now_ms)
   local actor_tag = digest.sha256_hex(actor_principal_id or "")

   if not enabled then
      local removed = waiting_room_store.clear(environment)
      if not removed then
         return nil, true
      end

      logger.info(
         "waiting_room_audit",
         {
            action = "disable",
            actor = actor_tag,
            request_id = request_id,
         }
      )
      local reset_state = default_state()
      reset_state.updatedAt = now_iso
      reset_state.updatedBy = actor_tag
      return reset_state, false
   end

   local ttl = ttl_seconds or DEFAULT_TTL_SECONDS
   local rate = rate_per_minute or DEFAULT_RATE_PER_MINUTE
   local queue_ttl = queue_ttl_seconds or DEFAULT_QUEUE_TTL_SECONDS
   local admission_ttl = admission_ttl_seconds or DEFAULT_ADMISSION_TTL_SECONDS

   local state: WaitingRoomState = {
      enabled = true,
      ratePerMinute = rate,
      queueTtlSeconds = queue_ttl,
      admissionTtlSeconds = admission_ttl,
      reason = reason or "",
      updatedAt = now_iso,
      updatedBy = actor_tag,
      expiresAt = clock.iso8601(now_ms + ttl * 1000),
   }

   local saved = waiting_room_store.save_config(environment, state, ttl)
   if not saved then
      return nil, true
   end

   logger.info(
      "waiting_room_audit",
      {
         action = "enable",
         rate_per_minute = rate,
         queue_ttl_seconds = queue_ttl,
         admission_ttl_seconds = admission_ttl,
         ttl_seconds = ttl,
         actor = actor_tag,
         request_id = request_id,
      }
   )
   return state, false
end

return waiting_room
