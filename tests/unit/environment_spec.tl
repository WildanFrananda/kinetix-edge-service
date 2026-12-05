local check = require("tests.support.check")
local environment = require("adapters.environment")
local type Environment = require("types.environment")

local function complete(): {string: string}
   return {
      EDGE_REDIS_HOST = "kinetix-redis",
      EDGE_REDIS_PORT = "6379",
      EDGE_REDIS_USER = "edge",
      EDGE_REDIS_PASSWORD = "secret",
      IDENTITY_HTTP_URL = "http://kinetix-identity-service:5000",
      EDGE_API_UPSTREAM = "http://kinetix-api-gateway:8000",
      KINETIX_BACKOFFICE_ORIGINS = "https://backoffice.example.com",
      KINETIX_SELLER_HOST = "seller.wildanfrananda.my.id",
      KINETIX_SERVICE_VERSION = "0123456789abcdef",
   }
end

local function read(values: {string: string}): Environment, {string}
   return environment.read(function(name: string): string
      return values[name]
   end)
end

describe("environment", function()
   it("reads every required variable", function()
      local read_environment = read(complete())
      check.equal(read_environment.redis_port, 6379, "port")
      check.equal(read_environment.identity_url, "http://kinetix-identity-service:5000", "identity")
      check.equal(read_environment.service_version, "0123456789abcdef", "version")
   end)

   it("names every missing variable", function()
      for _, name in ipairs(environment.names) do
         local values = complete()
         values[name] = nil
         local read_environment, problems = read(values)
         check.absent(read_environment, name .. " missing")
         check.equal(problems[1], name .. " is required", "problem for " .. name)
      end
   end)

   it("treats a blank value as missing", function()
      local values = complete()
      values["EDGE_REDIS_PASSWORD"] = "   "
      local _, problems = read(values)
      check.equal(problems[1], "EDGE_REDIS_PASSWORD is required", "blank")
   end)

   it("refuses values that cannot be what they name", function()
      local cases: {{string}} = {
         { "EDGE_REDIS_PORT", "0" },
         { "EDGE_REDIS_PORT", "redis" },
         { "IDENTITY_HTTP_URL", "kinetix-identity-service:5000" },
         { "EDGE_API_UPSTREAM", "http://kinetix-api-gateway:8000/api" },
         { "EDGE_API_UPSTREAM", "https://kinetix-api-gateway:8443" },
         { "KINETIX_SELLER_HOST", "https://seller.example" },
         { "KINETIX_SERVICE_VERSION", "unknown" },
         { "KINETIX_SERVICE_VERSION", "1.2.3-SNAPSHOT" },
      }
      for _, case in ipairs(cases) do
         local values = complete()
         values[case[1]] = case[2]
         local read_environment, problems = read(values)
         check.absent(read_environment, case[1] .. "=" .. case[2])
         check.present(problems[1], "problem for " .. case[1])
      end
   end)

   it("reads the backoffice's origins, an onion over http and the rest over https", function()
      local values = complete()
      values["KINETIX_BACKOFFICE_ORIGINS"] = " http://ABCDEFGHIJKLMNOPQRSTUVWXYZ234567abcdefghijklmnopqrstuv.onion"
         .. " , https://192.0.2.1 "
      local read_environment, problems = read(values)
      check.equal(#problems, 0, "no problem")
      check.equal(#read_environment.backoffice_origins, 2, "two origins")
      check.equal(
         read_environment.backoffice_origins[1],
         "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion",
         "the onion, lowered"
      )
      check.equal(read_environment.backoffice_origins[2], "https://192.0.2.1", "the tunnel address")
   end)

   it("refuses a backoffice origin that is not secure, not an origin, or not the backoffice's alone", function()
      local cases: {string} = {
         "http://backoffice.example.com",
         "backoffice.example.com",
         "https://backoffice.example.com/",
         "https://backoffice.example.com/path",
         "ftp://backoffice.example.com",
         ",",
         "https://192.0.2.1,https://192.0.2.1:9443",
         "https://seller.wildanfrananda.my.id",
      }
      for _, origins in ipairs(cases) do
         local values = complete()
         values["KINETIX_BACKOFFICE_ORIGINS"] = origins
         local read_environment, problems = read(values)
         check.absent(read_environment, origins)
         check.present(problems[1], "problem for " .. origins)
      end
   end)

   it("names a refused origin by its position, never by its value", function()
      local values = complete()
      values["KINETIX_BACKOFFICE_ORIGINS"] = "https://192.0.2.1,http://secretaddress.example"
      local _, problems = read(values)
      check.equal(
         problems[1],
         "KINETIX_BACKOFFICE_ORIGINS entry 2 may use http only for a .onion host, which browsers treat as secure",
         "positional problem"
      )
   end)

   it("refuses one host for both applications, since the port does not tell them apart", function()
      local values = complete()
      values["KINETIX_SELLER_HOST"] = "BACKOFFICE.example.com"
      check.absent(read(values), "same host")

      values["KINETIX_SELLER_HOST"] = "backoffice.example.com:8443"
      check.absent(read(values), "same host, another port")
   end)

   it("reads optional IDENTITY_CANARY_HTTP_URL only when configured and validates its base URL", function()
      local baseline = read(complete())
      check.absent(baseline.identity_canary_url, "absent when unset")

      local blank = complete()
      blank["IDENTITY_CANARY_HTTP_URL"] = "   "
      check.absent(read(blank).identity_canary_url, "absent when blank")

      local valid = complete()
      valid["IDENTITY_CANARY_HTTP_URL"] = "http://kinetix-identity-canary:5000"
      local parsed, problems = read(valid)
      check.equal(#problems, 0, "no problem for valid canary URL")
      check.equal(parsed.identity_canary_url, "http://kinetix-identity-canary:5000", "canary URL parsed")

      local bad = complete()
      bad["IDENTITY_CANARY_HTTP_URL"] = "http://kinetix-identity-canary:5000/bad"
      local rejected, bad_problems = read(bad)
      check.absent(rejected, "path in canary URL rejected")
      check.equal(
         bad_problems[1],
         "IDENTITY_CANARY_HTTP_URL must be http(s)://host[:port] with no path",
         "canary URL problem"
      )
   end)

   it("reads optional Turnstile env vars only as a valid triple", function()
      local baseline = read(complete())
      check.absent(baseline.turnstile_verify_url, "turnstile url absent when unset")
      check.absent(baseline.turnstile_secret_key, "turnstile secret absent when unset")
      check.absent(baseline.turnstile_site_key, "turnstile site key absent when unset")

      local half = complete()
      half["TURNSTILE_VERIFY_URL"] = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
      local rejected_half, half_problems = read(half)
      check.absent(rejected_half, "half-configured turnstile rejected")
      check.equal(
         half_problems[1],
         "TURNSTILE_VERIFY_URL, TURNSTILE_SECRET_KEY, and TURNSTILE_SITE_KEY must be set together",
         "paired turnstile message"
      )

      local bad_url = complete()
      bad_url["TURNSTILE_VERIFY_URL"] = "not-a-url"
      bad_url["TURNSTILE_SECRET_KEY"] = "secret-1"
      bad_url["TURNSTILE_SITE_KEY"] = "0x4AAAAAAB_site-key"
      local rejected_url = read(bad_url)
      check.absent(rejected_url, "invalid turnstile url rejected")

      local bad_site_key = complete()
      bad_site_key["TURNSTILE_VERIFY_URL"] = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
      bad_site_key["TURNSTILE_SECRET_KEY"] = "secret-1"
      bad_site_key["TURNSTILE_SITE_KEY"] = "bad<script>"
      local rejected_site_key, site_key_problems = read(bad_site_key)
      check.absent(rejected_site_key, "invalid turnstile site key rejected")
      check.equal(
         site_key_problems[1],
         "TURNSTILE_SITE_KEY must contain only letters, digits, hyphens, and underscores",
         "site key validation message"
      )

      local valid = complete()
      valid["TURNSTILE_VERIFY_URL"] = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
      valid["TURNSTILE_SECRET_KEY"] = "secret-1"
      valid["TURNSTILE_SITE_KEY"] = "0x4AAAAAAB_site-key"
      local parsed, problems = read(valid)
      check.equal(#problems, 0, "valid turnstile triple has no problems")
      check.equal(parsed.turnstile_secret_key, "secret-1", "secret read")
      check.equal(parsed.turnstile_site_key, "0x4AAAAAAB_site-key", "site key read")
   end)
end)
