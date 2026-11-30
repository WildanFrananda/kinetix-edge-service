local digest = require("adapters.digest")

local record rollout
end

function rollout.bucket(scope: string, name: string, subject: string): integer
   local hashed = digest.sha256_hex(scope .. ":" .. name .. ":" .. subject)
   local prefix = string.sub(hashed, 1, 8)
   local value = tonumber(prefix, 16)
   if value == nil then
      return 99
   end

   return math.floor(value % 100)
end

function rollout.contains(items: {string}, candidate: string): boolean
   if items == nil or candidate == nil or candidate == "" then
      return false
   end

   for _, item in ipairs(items) do
      if item == candidate then
         return true
      end
   end

   return false
end

function rollout.matches_percentage(
   scope: string,
   name: string,
   subject: string,
   percentage: integer
): boolean
   if percentage <= 0 then
      return false
   end

   if percentage >= 100 then
      return true
   end

   if subject == nil or subject == "" then
      return false
   end

   return rollout.bucket(scope, name, subject) < percentage
end

return rollout
