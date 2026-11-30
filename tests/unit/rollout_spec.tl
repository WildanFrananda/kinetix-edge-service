local check = require("tests.support.check")
local rollout = require("http.rollout")

describe("rollout", function()
   it("hashes a subject into a deterministic bucket between 0 and 99", function()
      local first = rollout.bucket("canary", "order", "usr-123")
      local second = rollout.bucket("canary", "order", "usr-123")
      check.equal(first, second, "same inputs always produce the same bucket")
      check.at_least(first, 0, "bucket lower bound")
      check.at_most(first, 99, "bucket upper bound")

      local other_flag = rollout.bucket("flag", "flash_sale_ui", "usr-123")
      check.at_least(other_flag, 0, "other scope lower bound")
      check.at_most(other_flag, 99, "other scope upper bound")
   end)

   it("matches explicit percentages deterministically without flipping", function()
      check.falsy(rollout.matches_percentage("canary", "order", "usr-123", 0), "0 percent excludes all")
      check.truthy(rollout.matches_percentage("canary", "order", nil, 100), "100 percent includes anonymous")
      check.truthy(rollout.matches_percentage("canary", "order", "usr-123", 100), "100 percent includes subject")
      check.falsy(rollout.matches_percentage("canary", "order", nil, 50), "partial rollout excludes nil subject")
      check.falsy(rollout.matches_percentage("canary", "order", "", 50), "partial rollout excludes empty subject")

      local bucket = rollout.bucket("canary", "order", "usr-123")
      check.truthy(
         rollout.matches_percentage("canary", "order", "usr-123", bucket + 1),
         "percentage strictly above bucket includes subject"
      )
      check.falsy(
         rollout.matches_percentage("canary", "order", "usr-123", bucket),
         "percentage equal to bucket excludes subject"
      )
   end)

   it("matches allowlists strictly by exact string", function()
      check.truthy(rollout.contains({ "usr-1", "usr-2" }, "usr-2"), "listed subject matched")
      check.falsy(rollout.contains({ "usr-1", "usr-2" }, "usr-3"), "unlisted subject excluded")
      check.falsy(rollout.contains({ "usr-1" }, nil), "nil candidate excluded")
   end)
end)
