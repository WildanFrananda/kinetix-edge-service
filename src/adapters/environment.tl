local type Environment = require("types.environment")

local record environment
   names: {string}
end

environment.names = {
   "EDGE_REDIS_HOST",
   "EDGE_REDIS_PORT",
   "EDGE_REDIS_USER",
   "EDGE_REDIS_PASSWORD",
   "IDENTITY_HTTP_URL",
   "EDGE_API_UPSTREAM",
   "KINETIX_BACKOFFICE_ORIGINS",
   "KINETIX_SELLER_HOST",
   "KINETIX_SERVICE_VERSION",
}

local UNIDENTIFIED_VERSIONS: {string} = { "unknown", "unset", "none", "n/a", "null", "dev", "latest" }

local function trimmed(value: string): string
   return (string.gsub(value, "^%s*(.-)%s*$", "%1"))
end

local function port_of(value: string): integer
   if string.match(value, "^%d+$") == nil then
      return nil
   end

   local port = math.floor(tonumber(value))
   if port < 1 or port > 65535 then
      return nil
   end

   return port
end

local function is_base_url(value: string): boolean
   return string.match(value, "^https?://[%w%.%-]+$") ~= nil
      or string.match(value, "^https?://[%w%.%-]+:%d+$") ~= nil
end

local function is_plain_base_url(value: string): boolean
   return string.match(value, "^http://[%w%.%-]+$") ~= nil
      or string.match(value, "^http://[%w%.%-]+:%d+$") ~= nil
end

local function is_host(value: string): boolean
   return string.match(value, "^[%w%.%-]+$") ~= nil
      or string.match(value, "^[%w%.%-]+:%d+$") ~= nil
end

local function identifies_a_build(value: string): boolean
   local lowered = string.lower(value)
   for _, unidentified in ipairs(UNIDENTIFIED_VERSIONS) do
      if lowered == unidentified then
         return false
      end
   end

   if string.match(lowered, "^0%.0%.0") ~= nil then
      return false
   end

   return string.match(lowered, "%-snapshot$") == nil and string.match(lowered, "%-dev$") == nil
end

local function hostname_of(host: string): string
   return (string.gsub(string.lower(host), ":%d+$", ""))
end

local function origin_parts(value: string): string, string
   local scheme, host = string.match(value, "^(https?)://([%w%.%-]+)$")
   if scheme == nil then
      scheme, host = string.match(value, "^(https?)://([%w%.%-]+:%d+)$")
   end

   return scheme, host
end

local function backoffice_origins(value: string, seller_hostname: string, problems: {string}): {string}
   local origins: {string} = {}
   local seen: {string: boolean} = {}
   local position = 0

   for entry in string.gmatch(value, "[^,]+") do
      position = position + 1
      local origin = string.lower(trimmed(entry))
      local scheme, host = origin_parts(origin)
      local label = "KINETIX_BACKOFFICE_ORIGINS entry " .. tostring(position)
      if scheme == nil then
         table.insert(problems, label .. " must be http(s)://host[:port] with no path")
      else
         local hostname = hostname_of(host)
         if scheme == "http" and string.match(hostname, "%.onion$") == nil then
            table.insert(problems, label .. " may use http only for a .onion host, which browsers treat as secure")
         elseif seen[hostname] then
            table.insert(problems, label .. " repeats a host name an earlier entry names")
         elseif hostname == seller_hostname then
            table.insert(problems, label .. " names KINETIX_SELLER_HOST's host; each app needs its own")
         else
            seen[hostname] = true
            table.insert(origins, origin)
         end
      end
   end

   if position == 0 then
      table.insert(problems, "KINETIX_BACKOFFICE_ORIGINS must name at least one origin")
   end

   return origins
end

local function check(problems: {string}, holds: boolean, problem: string)
   if not holds then
      table.insert(problems, problem)
   end
end

function environment.read(getenv: function(string): string): Environment, {string}
   local values: {string: string} = {}
   local problems: {string} = {}

   for _, name in ipairs(environment.names) do
      local raw = getenv(name)
      local value = raw ~= nil and trimmed(raw) or ""
      if value == "" then
         table.insert(problems, name .. " is required")
      else
         values[name] = value
      end
   end

   if #problems > 0 then
      return nil, problems
   end

   local port = port_of(values["EDGE_REDIS_PORT"])
   check(problems, port ~= nil, "EDGE_REDIS_PORT must be a TCP port")
   check(
      problems,
      is_base_url(values["IDENTITY_HTTP_URL"]),
      "IDENTITY_HTTP_URL must be http(s)://host[:port] with no path"
   )
   check(
      problems,
      is_plain_base_url(values["EDGE_API_UPSTREAM"]),
      "EDGE_API_UPSTREAM must be http://host[:port] with no path: the gateway's internal plaintext listener"
   )
   check(problems, is_host(values["KINETIX_SELLER_HOST"]), "KINETIX_SELLER_HOST must be host or host:port")
   local origins = backoffice_origins(
      values["KINETIX_BACKOFFICE_ORIGINS"],
      hostname_of(values["KINETIX_SELLER_HOST"]),
      problems
   )
   check(
      problems,
      identifies_a_build(values["KINETIX_SERVICE_VERSION"]),
      "KINETIX_SERVICE_VERSION must identify a build"
   )

   local raw_identity_canary = getenv("IDENTITY_CANARY_HTTP_URL")
   local identity_canary_url = raw_identity_canary ~= nil and trimmed(raw_identity_canary) or ""
   if identity_canary_url ~= "" then
      check(
         problems,
         is_base_url(identity_canary_url),
         "IDENTITY_CANARY_HTTP_URL must be http(s)://host[:port] with no path"
      )
   else
      identity_canary_url = nil
   end

   local raw_turnstile_url = getenv("TURNSTILE_VERIFY_URL")
   local raw_turnstile_secret = getenv("TURNSTILE_SECRET_KEY")
   local raw_turnstile_site_key = getenv("TURNSTILE_SITE_KEY")
   local turnstile_verify_url = raw_turnstile_url ~= nil and trimmed(raw_turnstile_url) or ""
   local turnstile_secret_key = raw_turnstile_secret ~= nil and trimmed(raw_turnstile_secret) or ""
   local turnstile_site_key = raw_turnstile_site_key ~= nil and trimmed(raw_turnstile_site_key) or ""
   if turnstile_verify_url ~= "" or turnstile_secret_key ~= "" or turnstile_site_key ~= "" then
      check(
         problems,
         turnstile_verify_url ~= "" and turnstile_secret_key ~= "" and turnstile_site_key ~= "",
         "TURNSTILE_VERIFY_URL, TURNSTILE_SECRET_KEY, and TURNSTILE_SITE_KEY must be set together"
      )
      if turnstile_verify_url ~= "" then
         local valid_url = string.match(turnstile_verify_url, "^https?://[%w%.%-]+$") ~= nil
            or string.match(turnstile_verify_url, "^https?://[%w%.%-]+:%d+$") ~= nil
            or string.match(turnstile_verify_url, "^https?://[%w%.%-]+/[^%s]*$") ~= nil
            or string.match(turnstile_verify_url, "^https?://[%w%.%-]+:%d+/[^%s]*$") ~= nil
         check(problems, valid_url, "TURNSTILE_VERIFY_URL must be a valid http(s) URL")
      end
      if turnstile_site_key ~= "" then
         check(
            problems,
            string.match(turnstile_site_key, "^[%w_%-]+$") ~= nil,
            "TURNSTILE_SITE_KEY must contain only letters, digits, hyphens, and underscores"
         )
      end
   else
      turnstile_verify_url = nil
      turnstile_secret_key = nil
      turnstile_site_key = nil
   end

   if #problems > 0 then
      return nil, problems
   end

   return {
      redis_host = values["EDGE_REDIS_HOST"],
      redis_port = port,
      redis_user = values["EDGE_REDIS_USER"],
      redis_password = values["EDGE_REDIS_PASSWORD"],
      identity_url = values["IDENTITY_HTTP_URL"],
      identity_canary_url = identity_canary_url,
      api_upstream = values["EDGE_API_UPSTREAM"],
      turnstile_verify_url = turnstile_verify_url,
      turnstile_secret_key = turnstile_secret_key,
      turnstile_site_key = turnstile_site_key,
      backoffice_origins = origins,
      seller_host = values["KINETIX_SELLER_HOST"],
      service_version = values["KINETIX_SERVICE_VERSION"],
   }, problems
end

return environment
