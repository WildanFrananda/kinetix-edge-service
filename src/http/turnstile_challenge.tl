local cjson = require("cjson.safe")
local respond = require("http.respond")
local secure_random = require("adapters.secure_random")
local settings = require("http.settings")
local turnstile = require("http.turnstile")
local type RequestContext = require("types.request_context")

local record turnstile_challenge
end

local function csp_with(nonce: string, frame_ancestors: string): string
   return "default-src 'none'; "
      .. "script-src 'nonce-"
      .. nonce
      .. "' https://challenges.cloudflare.com; "
      .. "frame-src https://challenges.cloudflare.com; "
      .. "connect-src https://challenges.cloudflare.com; "
      .. "style-src 'nonce-"
      .. nonce
      .. "'; "
      .. "frame-ancestors "
      .. frame_ancestors
end

function turnstile_challenge.csp(nonce: string): string
   return csp_with(nonce, "'none'")
end

function turnstile_challenge.bff_csp(nonce: string): string
   return csp_with(nonce, "'self'")
end

function turnstile_challenge.html(site_key: string, nonce: string): string
   return table.concat({
      "<!DOCTYPE html>",
      '<html lang="en">',
      "<head>",
      '  <meta charset="utf-8" />',
      '  <meta name="viewport" content="width=device-width, initial-scale=1.0" />',
      '  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js'
         .. '?onload=renderTurnstile" async defer></script>',
      '  <style nonce="' .. nonce .. '">',
      "    html, body { margin: 0; padding: 16px 0; display: flex; justify-content: center;"
         .. " background: transparent; font-family: system-ui, -apple-system, sans-serif; }",
      "  </style>",
      "</head>",
      "<body>",
      '  <div id="turnstile-container"></div>',
      '  <script nonce="' .. nonce .. '">',
      "    function notifyHost(type, value) {",
      "      var bridge = window.TurnstileBridge;",
      "      if (bridge && typeof bridge.onToken === 'function' && typeof bridge.onError === 'function') {",
      "        if (type === 'token') { bridge.onToken(value); } else { bridge.onError(value); }",
      "        return;",
      "      }",
      "      if (bridge && typeof bridge.postMessage === 'function') {",
      "        bridge.postMessage(JSON.stringify({ type: type, value: value }));",
      "        return;",
      "      }",
      "      var wk = window.webkit && window.webkit.messageHandlers;",
      "      var iosHandler = wk && wk.turnstileBridge;",
      "      if (iosHandler && typeof iosHandler.postMessage === 'function') {",
      "        iosHandler.postMessage({ type: type, value: value });",
      "      }",
      "    }",
      "    function renderTurnstile() {",
      "      if (!window.turnstile) {",
      "        notifyHost('error', 'unavailable');",
      "        return;",
      "      }",
      "      window.turnstile.render('#turnstile-container', {",
      "        sitekey: '" .. site_key .. "',",
      "        callback: function(token) { notifyHost('token', String(token || '')); },",
      "        'error-callback': function(code) { notifyHost('error', String(code || 'error')); },",
      "        'expired-callback': function() { notifyHost('error', 'expired'); }",
      "      });",
      "    }",
      "  </script>",
      "</body>",
      "</html>",
   }, "\n")
end

function turnstile_challenge.bff_html(site_key: string, nonce: string, target_origin: string): string
   local encoded_origin = cjson.encode(target_origin) or "''"
   return table.concat({
      "<!DOCTYPE html>",
      '<html lang="en">',
      "<head>",
      '  <meta charset="utf-8" />',
      '  <meta name="viewport" content="width=device-width, initial-scale=1.0" />',
      '  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js'
         .. '?onload=renderTurnstile" async defer></script>',
      '  <style nonce="' .. nonce .. '">',
      "    html, body { margin: 0; padding: 16px 0; display: flex; justify-content: center;"
         .. " background: transparent; font-family: system-ui, -apple-system, sans-serif; }",
      "  </style>",
      "</head>",
      "<body>",
      '  <div id="turnstile-container"></div>',
      '  <script nonce="' .. nonce .. '">',
      "    var targetOrigin = " .. encoded_origin .. ";",
      "    function notifyParent(type, value) {",
      "      if (window.parent && window.parent !== window) {",
      "        window.parent.postMessage(",
      "          { source: 'kinetix-turnstile', type: type, value: value },",
      "          targetOrigin",
      "        );",
      "      }",
      "    }",
      "    function renderTurnstile() {",
      "      if (!window.turnstile) {",
      "        notifyParent('error', 'unavailable');",
      "        return;",
      "      }",
      "      window.turnstile.render('#turnstile-container', {",
      "        sitekey: '" .. site_key .. "',",
      "        callback: function(token) { notifyParent('token', String(token || '')); },",
      "        'error-callback': function(code) { notifyParent('error', String(code || 'error')); },",
      "        'expired-callback': function() { notifyParent('error', 'expired'); }",
      "      });",
      "    }",
      "  </script>",
      "</body>",
      "</html>",
   }, "\n")
end

local function prepare(request: RequestContext): string, string
   local environment = settings.current.environment
   if not turnstile.is_configured(environment) then
      respond.error("BOT_CHALLENGE_UNAVAILABLE", request.request_id, nil)
      return nil, nil
   end

   local nonce = secure_random.hex(16)
   if nonce == nil then
      respond.error("INTERNAL_ERROR", request.request_id, nil)
      return nil, nil
   end

   return environment.turnstile_site_key, nonce
end

function turnstile_challenge.serve(request: RequestContext)
   local site_key, nonce = prepare(request)
   if site_key == nil then
      return
   end

   local body = turnstile_challenge.html(site_key, nonce)
   respond.html(200, body, turnstile_challenge.csp(nonce))
end

function turnstile_challenge.serve_bff(request: RequestContext)
   local site_key, nonce = prepare(request)
   if site_key == nil then
      return
   end

   ngx.header["X-Frame-Options"] = "SAMEORIGIN"
   local body = turnstile_challenge.bff_html(site_key, nonce, request.app.origin)
   respond.html(200, body, turnstile_challenge.bff_csp(nonce))
end

return turnstile_challenge
