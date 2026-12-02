local cjson = require("cjson.safe")
local http_client = require("adapters.http_client")
local metrics = require("adapters.metrics")
local timing = require("config.timing")

local record turnstile_client
end

function turnstile_client.verify(
   verify_url: string,
   secret_key: string,
   token: string,
   remote_ip: string
): boolean, boolean
   local payload = "secret=" .. ngx.escape_uri(secret_key)
      .. "&response=" .. ngx.escape_uri(token)
   if remote_ip ~= nil and remote_ip ~= "" then
      payload = payload .. "&remoteip=" .. ngx.escape_uri(remote_ip)
   end

   local reply = http_client.request(
      verify_url,
      {
         method = "POST",
         body = payload,
         headers = {
            ["Content-Type"] = "application/x-www-form-urlencoded",
         },
      },
      {
         connect_ms = timing.turnstile_connect_ms,
         send_ms = timing.turnstile_send_ms,
         read_ms = timing.turnstile_read_ms,
      }
   )
   if not reply.reached or reply.status >= 500 then
      metrics.dependency_failed("turnstile")
      return false, true
   end

   if reply.status ~= 200 then
      return false, false
   end

   local decoded = cjson.decode(reply.body)
   if not (decoded is cjson.Document) then
      metrics.dependency_failed("turnstile")
      return false, true
   end

   return decoded["success"] == true, false
end

return turnstile_client
