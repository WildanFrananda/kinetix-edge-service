local type CanaryRule = require("types.canary_rule")

local record canaries_config
   services: {string}
   rules: {string: CanaryRule}
end

canaries_config.services = {
   "identity",
   "order",
   "payment",
}

canaries_config.rules = {
   identity = {
      service = "identity",
      default_variant = "control",
      canary_variant = "canary",
   },
   order = {
      service = "order",
      default_variant = "control",
      canary_variant = "canary",
   },
   payment = {
      service = "payment",
      default_variant = "control",
      canary_variant = "canary",
   },
}

function canaries_config.find(service: string): CanaryRule
   if service == nil or service == "" then
      return nil
   end

   return canaries_config.rules[string.lower(service)]
end

return canaries_config
