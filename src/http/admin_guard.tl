local cjson = require("cjson.safe")
local redis = require("resty.redis")
local redis_store = require("adapters.redis_store")
local respond = require("http.respond")
local session_use = require("http.session_use")
local sessions = require("http.sessions")
local type RequestContext = require("types.request_context")
local type Session = require("types.session")

local record admin_guard
end

local MAX_REASON_LEN = 200
local MAX_PRINCIPALS = 50
local MAX_PRINCIPAL_LEN = 64
local MAX_ROLES = 10
local MAX_VARIANT_LEN = 32

function admin_guard.open_admin_session(request: RequestContext): redis.Client, Session
   local client = sessions.open()
   if client == nil then
      respond.error("SESSION_STORE_UNAVAILABLE", request.request_id, nil)
      return nil, nil
   end

   local session = session_use.usable(client, request)
   if session == nil then
      redis_store.release(client)
      return nil, nil
   end

   if string.lower(session.role or "") ~= "admin" then
      redis_store.release(client)
      respond.error("ROLE_REFUSED", request.request_id, nil)
      return nil, nil
   end

   return client, session
end

function admin_guard.optional_integer(
   doc: cjson.Document,
   name: string,
   low: integer,
   high: integer
): integer, boolean
   local raw = doc[name]
   if raw == nil then
      return nil, true
   end

   if not (raw is number) or raw ~= math.floor(raw) or raw < low or raw > high then
      return nil, false
   end

   return math.floor(raw), true
end

function admin_guard.optional_reason(doc: cjson.Document): string, boolean
   local raw = doc["reason"]
   if raw == nil then
      return nil, true
   end

   if not (raw is string) or #raw > MAX_REASON_LEN then
      return nil, false
   end

   return raw, true
end

function admin_guard.optional_string_list(
   doc: cjson.Document,
   field: string,
   max_items: integer,
   max_len: integer,
   pattern: string,
   lowercase: boolean
): {string}, boolean
   local raw = doc[field]
   if raw == nil then
      return nil, true
   end

   if not (raw is cjson.Object) then
      return nil, false
   end

   local map = raw as cjson.Object
   local key_count = 0
   for _, _ in pairs(map) do
      key_count = key_count + 1
   end

   local items = raw as {cjson.Leaf}
   if key_count ~= #items then
      return nil, false
   end

   local out: {string} = {}
   local seen: {string: boolean} = {}
   for _, value in ipairs(items) do
      if not (value is string) or value == "" or #value > max_len then
         return nil, false
      end

      local entry = lowercase and string.lower(value) or value
      if pattern ~= nil and string.match(entry, pattern) == nil then
         return nil, false
      end

      if not seen[entry] then
         seen[entry] = true
         table.insert(out, entry)
      end

      if #out > max_items then
         return nil, false
      end
   end

   return out, true
end

function admin_guard.optional_principals(doc: cjson.Document): {string}, boolean
   return admin_guard.optional_string_list(
      doc,
      "principals",
      MAX_PRINCIPALS,
      MAX_PRINCIPAL_LEN,
      "^[^%s]+$",
      false
   )
end

function admin_guard.optional_roles(doc: cjson.Document): {string}, boolean
   return admin_guard.optional_string_list(
      doc,
      "roles",
      MAX_ROLES,
      32,
      "^[a-z0-9_]+$",
      true
   )
end

function admin_guard.required_boolean(doc: cjson.Document, name: string): boolean, boolean
   if doc == nil then
      return false, false
   end

   local raw = doc[name]
   if not (raw is boolean) then
      return false, false
   end

   return raw as boolean, true
end

function admin_guard.optional_variant(doc: cjson.Document): string, boolean
   local raw = doc["variant"]
   if raw == nil then
      return nil, true
   end

   if not (raw is string) or raw == "" or #raw > MAX_VARIANT_LEN then
      return nil, false
   end

   if string.match(raw, "^[a-z0-9_%-]+$") == nil then
      return nil, false
   end

   return raw, true
end

return admin_guard
