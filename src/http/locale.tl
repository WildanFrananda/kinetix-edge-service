local record locale
end

local SUPPORTED: {string: string} = {
   ["id"] = "id",
   ["in"] = "id",
   ["en"] = "en",
}

local DEFAULT_LOCALE = "en"
local MAX_TAG_BYTES = 64

local function trimmed(value: string): string
   return (string.gsub(value, "^%s*(.-)%s*$", "%1"))
end

local function parse_quality(params: string): number
   if params == nil or params == "" then
      return 1
   end

   local q_raw = string.match(string.lower(params), ";%s*q%s*=%s*([^;%s]+)")
   if q_raw == nil then
      return 1
   end

   local value = tonumber(q_raw)
   if value == nil or value < 0 or value > 1 then
      return 0
   end

   return value
end

function locale.resolve(accept_language: string): string
   if accept_language == nil then
      return DEFAULT_LOCALE
   end

   local clean = trimmed(accept_language)
   if clean == "" then
      return DEFAULT_LOCALE
   end

   local best_locale = DEFAULT_LOCALE
   local best_weight = 0.0
   local found = false

   for entry in string.gmatch(clean, "[^,]+") do
      local item = trimmed(entry)
      if item ~= "" and #item <= MAX_TAG_BYTES then
         local semi = string.find(item, ";", 1, true)
         local tag = semi ~= nil and trimmed(string.sub(item, 1, semi - 1)) or item
         local params = semi ~= nil and string.sub(item, semi) or ""
         local weight = parse_quality(params)
         if weight > 0 then
            local lower_tag = string.lower(tag)
            local primary = string.match(lower_tag, "^([a-z]+)%-")
               or string.match(lower_tag, "^([a-z]+)$")
            local matched = primary ~= nil and SUPPORTED[primary] or nil
            if matched ~= nil and (not found or weight > best_weight) then
               best_locale = matched
               best_weight = weight
               found = true
            end
         end
      end
   end

   return best_locale
end

return locale
