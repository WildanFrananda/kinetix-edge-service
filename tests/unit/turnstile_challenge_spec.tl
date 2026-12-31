local check = require("tests.support.check")
local turnstile_challenge = require("http.turnstile_challenge")

describe("turnstile_challenge", function()
   it("builds a strict nonce CSP without unsafe-inline and frames locked to none", function()
      local csp = turnstile_challenge.csp("0123456789abcdef")
      check.present(string.find(csp, "default-src 'none'", 1, true), "default-src none")
      check.present(
         string.find(csp, "script-src 'nonce-0123456789abcdef' https://challenges.cloudflare.com", 1, true),
         "nonce script-src"
      )
      check.present(string.find(csp, "frame-src https://challenges.cloudflare.com", 1, true), "frame-src cloudflare")
      check.present(string.find(csp, "style-src 'nonce-0123456789abcdef'", 1, true), "nonce style-src")
      check.present(string.find(csp, "frame-ancestors 'none'", 1, true), "frame-ancestors none")
      check.absent(string.find(csp, "unsafe-inline", 1, true), "no unsafe-inline")
   end)

   it("renders the hosted challenge HTML with site key, nonce, and mobile JS bridges", function()
      local html = turnstile_challenge.html("0x4AAAAAAB_test", "deadbeef")
      check.present(string.find(html, "sitekey: '0x4AAAAAAB_test'", 1, true), "embeds site key")
      check.present(string.find(html, '<script nonce="deadbeef">', 1, true), "embeds script nonce")
      check.present(string.find(html, '<style nonce="deadbeef">', 1, true), "embeds style nonce")
      check.present(string.find(html, "window.TurnstileBridge", 1, true), "supports Android/Flutter bridge")
      check.present(string.find(html, "window.webkit.messageHandlers", 1, true), "supports iOS WKWebView bridge")
      check.present(string.find(html, "wk.turnstileBridge", 1, true), "targets turnstileBridge handler")
   end)

   it("builds same-origin BFF challenge CSP and parent postMessage HTML pinned to app origin", function()
      local csp = turnstile_challenge.bff_csp("fedcba9876543210")
      check.present(string.find(csp, "default-src 'none'", 1, true), "default-src none")
      check.present(
         string.find(csp, "script-src 'nonce-fedcba9876543210' https://challenges.cloudflare.com", 1, true),
         "nonce script-src"
      )
      check.present(string.find(csp, "frame-ancestors 'self'", 1, true), "frame-ancestors self")
      check.absent(string.find(csp, "unsafe-inline", 1, true), "no unsafe-inline")

      local html = turnstile_challenge.bff_html(
         "0x4AAAAAAB_bff",
         "cafebabe",
         "https://seller.wildanfrananda.my.id"
      )
      check.present(string.find(html, "sitekey: '0x4AAAAAAB_bff'", 1, true), "embeds site key")
      check.present(string.find(html, '<script nonce="cafebabe">', 1, true), "embeds script nonce")
      check.present(string.find(html, "window.parent.postMessage", 1, true), "uses parent postMessage")
      check.present(string.find(html, "source: 'kinetix-turnstile'", 1, true), "tags turnstile message source")
      check.present(
         string.find(html, 'var targetOrigin = "https://seller.wildanfrananda.my.id";', 1, true),
         "pins postMessage targetOrigin to app origin"
      )
      check.absent(string.find(html, "window.TurnstileBridge", 1, true), "omits mobile bridges on BFF page")
   end)
end)
