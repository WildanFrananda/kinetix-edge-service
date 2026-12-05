local cjson = require("cjson.safe")
local errors = require("http.errors")
local type EdgeError = require("types.edge_error")
local type ErrorBody = require("types.error_body")
local type WaitingRoomResult = require("types.waiting_room_result")

local record respond
end

local function cookies_out(set_cookies: {string})
   if set_cookies ~= nil and #set_cookies > 0 then
      ngx.header["Set-Cookie"] = set_cookies
   end
end

function respond.raw(status: integer, body: string, set_cookies: {string})
   ngx.status = status
   ngx.header["Content-Type"] = "application/json"
   cookies_out(set_cookies)
   ngx.print(body)
end

function respond.json<T>(status: integer, value: T, set_cookies: {string})
   local body = cjson.encode(value)
   if body == nil then
      body = "{}"
   end

   respond.raw(status, body, set_cookies)
end

function respond.no_content(set_cookies: {string})
   ngx.status = 204
   cookies_out(set_cookies)
end

function respond.edge_error(failure: EdgeError, request_id: string, set_cookies: {string}, retry_after: string)
   local body: ErrorBody = { error = failure.code, message = failure.message, requestId = request_id }
   if retry_after ~= nil then
      ngx.header["Retry-After"] = retry_after
   end

   respond.json(failure.status, body, set_cookies)
end

function respond.upgrade_required(
   failure: EdgeError,
   request_id: string,
   minimum_version: string,
   store_url: string
)
   local body: ErrorBody = {
      error = failure.code,
      message = failure.message,
      requestId = request_id,
      minimumVersion = minimum_version,
      storeUrl = store_url,
   }
   respond.json(failure.status, body, nil)
end

function respond.feature_disabled(failure: EdgeError, request_id: string, retry_after: string, message_key: string)
   local body: ErrorBody = {
      error = failure.code,
      message = failure.message,
      requestId = request_id,
      messageKey = message_key,
   }
   if retry_after ~= nil then
      ngx.header["Retry-After"] = retry_after
   end

   respond.json(failure.status, body, nil)
end

function respond.waiting_room_queued(
   failure: EdgeError,
   request_id: string,
   result: WaitingRoomResult
)
   local body: ErrorBody = {
      error = failure.code,
      message = failure.message,
      requestId = request_id,
      position = result.position,
      ahead = result.ahead,
      totalQueued = result.total_queued,
      pollAfterSeconds = result.poll_after_seconds,
      waitingRoomUrl = "/api/v1/edge/waiting-room",
   }
   ngx.header["Retry-After"] = tostring(result.poll_after_seconds)
   respond.json(failure.status, body, nil)
end

function respond.error(code: string, request_id: string, set_cookies: {string})
   respond.edge_error(errors.catalogue[code], request_id, set_cookies, nil)
end

function respond.bot_challenge(code: string, request_id: string, challenge_url: string)
   local failure = errors.catalogue[code]
   local body: ErrorBody = {
      error = failure.code,
      message = failure.message,
      requestId = request_id,
      challengeUrl = challenge_url,
   }
   respond.json(failure.status, body, nil)
end

function respond.html(status: integer, body: string, csp: string)
   ngx.status = status
   ngx.header["Content-Type"] = "text/html; charset=utf-8"
   if csp ~= nil then
      ngx.header["Content-Security-Policy"] = csp
   end
   ngx.print(body)
end

function respond.method_not_allowed(allowed: string, request_id: string)
   ngx.header["Allow"] = allowed
   respond.error("METHOD_NOT_ALLOWED", request_id, nil)
end

return respond
