local cjson = require("cjson.safe")

local record turnstile
end

local counters: {string: integer} = {
   verify = 0,
}

local function url_decode(value: string): string
   local spaced = string.gsub(value, "+", " ")
   return (string.gsub(spaced, "%%(%x%x)", function(hex: string): string
      return string.char(tonumber(hex, 16))
   end))
end

local function parse_form(raw: string): {string: string}
   local fields: {string: string} = {}
   for pair in string.gmatch(raw or "", "[^&]+") do
      local eq = string.find(pair, "=", 1, true)
      if eq ~= nil then
         local key = url_decode(string.sub(pair, 1, eq - 1))
         local val = url_decode(string.sub(pair, eq + 1))
         fields[key] = val
      end
   end

   return fields
end

local function answer(status: integer, doc: {string: cjson.Field})
   ngx.status = status
   ngx.header["Content-Type"] = "application/json"
   ngx.print(cjson.encode(doc))
end

function turnstile.serve()
   local uri = ngx.var.uri
   if uri == "/turnstile/health" then
      return answer(200, { ok = true })
   end

   if uri == "/__fake/state" then
      return answer(200, { counters = counters })
   end

   if uri == "/__fake/reset" then
      counters["verify"] = 0
      return answer(200, { reset = true })
   end

   if uri == "/turnstile/v0/siteverify" then
      counters["verify"] = (counters["verify"] or 0) + 1
      ngx.req.read_body()
      local form = parse_form(ngx.req.get_body_data())
      local token = form["response"] or ""
      local secret = form["secret"] or ""

      if token == "unavailable-token" then
         return answer(503, { success = false })
      end

      if secret == "turnstile-test-secret" and token == "valid-token" then
         return answer(200, { success = true, remoteip = form["remoteip"] or "" })
      end

      return answer(200, { success = false })
   end

   answer(404, { error = "not_found" })
end

return turnstile
