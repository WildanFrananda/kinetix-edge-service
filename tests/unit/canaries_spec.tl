local canaries = require("http.canaries")
local canaries_config = require("config.canaries")
local check = require("tests.support.check")
local rollout = require("http.rollout")
local type CanaryState = require("types.canary_state")

describe("canaries", function()
   local order_rule = canaries_config.find("order")

   it("defaults to control when disabled or unconfigured", function()
      local decision = canaries.evaluate_state(order_rule, nil, "usr-1")
      check.falsy(decision.is_canary, "disabled canary is inactive")
      check.equal(decision.variant, "control", "default control variant")
      check.absent(decision.header_value, "no experiment hint when disabled")
   end)

   it("selects canary for explicitly listed principals even at 0 percent", function()
      local state: CanaryState = {
         service = "order",
         enabled = true,
         percentage = 0,
         principals = { "usr-vip-1" },
         variant = "canary",
         reason = "beta",
         updatedAt = "",
         updatedBy = "",
         expiresAt = "",
      }
      local listed = canaries.evaluate_state(order_rule, state, "usr-vip-1")
      check.truthy(listed.is_canary, "listed principal enters canary")
      check.equal(listed.variant, "canary", "canary variant")
      check.equal(listed.header_value, "order=canary", "canary header")

      local unlisted = canaries.evaluate_state(order_rule, state, "usr-other")
      check.falsy(unlisted.is_canary, "unlisted stays on control")
      check.equal(unlisted.header_value, "order=control", "control header")
   end)

   it("uses sticky sub hashing for percentage rollouts", function()
      local bucket = rollout.bucket("canary", "order", "usr-sticky")
      local above_state: CanaryState = {
         service = "order",
         enabled = true,
         percentage = bucket + 1,
         principals = {},
         variant = "canary",
         reason = "pct",
         updatedAt = "",
         updatedBy = "",
         expiresAt = "",
      }
      local in_canary = canaries.evaluate_state(order_rule, above_state, "usr-sticky")
      check.truthy(in_canary.is_canary, "subject in percentage enters canary")
      check.equal(in_canary.header_value, "order=canary", "sticky canary header")

      local anon = canaries.evaluate_state(order_rule, above_state, nil)
      if bucket + 1 < 100 then
         check.falsy(anon.is_canary, "anonymous request stays control on partial rollout")
      end
   end)
end)
