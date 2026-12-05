local respond = require("http.respond")
local secure_random = require("adapters.secure_random")
local settings = require("http.settings")
local turnstile = require("http.turnstile")
local type RequestContext = require("types.request_context")

local record turnstile_challenge
end

function turnstile_challenge.csp(nonce: string): string
   return "default-src 'none'; "
      .. "script-src 'nonce-"
      .. nonce
      .. "' https://challenges.cloudflare.com; "
      .. "frame-src https://challenges.cloudflare.com; "
      .. "connect-src https://challenges.cloudflare.com; "
      .. "style-src 'nonce-"
      .. nonce
      .. "'; "
      .. "frame-ancestors 'none'"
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

function turnstile_challenge.serve(request: RequestContext)
   local environment = settings.current.environment
   if not turnstile.is_configured(environment) then
      respond.error("BOT_CHALLENGE_UNAVAILABLE", request.request_id, nil)
      return
   end

   local nonce = secure_random.hex(16)
   if nonce == nil then
      respond.error("INTERNAL_ERROR", request.request_id, nil)
      return
   end

   local body = turnstile_challenge.html(environment.turnstile_site_key, nonce)
   respond.html(200, body, turnstile_challenge.csp(nonce))
end

return turnstile_challenge
