local check = require("tests.support.check")
local flags = require("http.flags")
local flags_config = require("config.flags")
local rollout = require("http.rollout")
local type FlagState = require("types.flag_state")

describe("flags", function()
   local flash_rule = flags_config.find("flash_sale_ui")
   local review_rule = flags_config.find("review_media_upload")

   it("returns rule defaults when no override exists", function()
      local evaluated = flags.evaluate_state(flash_rule, nil, "usr-1", "customer", "1.0.0")
      check.falsy(evaluated.enabled, "flash_sale_ui disabled by default")
      check.equal(evaluated.variant, "off", "default variant")
   end)

   it("gates by minAppVersion, role, principal allowlist, and sticky percentage", function()
      local bucket = rollout.bucket("flag", "review_media_upload", "usr-buyer-1")
      local state: FlagState = {
         name = "review_media_upload",
         enabled = true,
         variant = "v2",
         percentage = bucket + 1,
         principals = { "usr-qa-1" },
         roles = { "buyer" },
         minAppVersion = "2.1.0",
         reason = "gradual rollout",
         updatedAt = "",
         updatedBy = "",
         expiresAt = "",
      }

      local old_app = flags.evaluate_state(review_rule, state, "usr-qa-1", "customer", "2.0.9")
      check.falsy(old_app.enabled, "app below minAppVersion denied")

      local no_version = flags.evaluate_state(review_rule, state, "usr-qa-1", "customer", "")
      check.falsy(no_version.enabled, "missing app version denied when minAppVersion set")

      local qa = flags.evaluate_state(review_rule, state, "usr-qa-1", "seller", "2.1.0")
      check.truthy(qa.enabled, "listed principal enabled when minAppVersion met")
      check.equal(qa.variant, "v2", "active variant")

      local wrong_role = flags.evaluate_state(review_rule, state, "usr-buyer-1", "seller", "2.2.0")
      check.falsy(wrong_role.enabled, "non-matching role excluded")

      local customer_mapped = flags.evaluate_state(review_rule, state, "usr-buyer-1", "customer", "2.1.0")
      check.truthy(customer_mapped.enabled, "customer maps to buyer class and matches bucket")
      check.equal(customer_mapped.variant, "v2", "customer receives variant")
   end)
end)
