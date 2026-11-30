local type FlagRule = require("types.flag_rule")

local record flags_config
   names: {string}
   rules: {string: FlagRule}
end

flags_config.names = {
   "flash_sale_ui",
   "instant_checkout",
   "courier_live_map",
   "passkey_prompt",
   "wallet_topup_v2",
   "review_media_upload",
}

flags_config.rules = {
   flash_sale_ui = {
      name = "flash_sale_ui",
      default_enabled = false,
      default_variant = "off",
      default_percentage = 0,
      default_roles = {},
   },
   instant_checkout = {
      name = "instant_checkout",
      default_enabled = false,
      default_variant = "standard",
      default_percentage = 0,
      default_roles = {},
   },
   courier_live_map = {
      name = "courier_live_map",
      default_enabled = true,
      default_variant = "v1",
      default_percentage = 100,
      default_roles = { "courier", "buyer", "seller", "admin" },
   },
   passkey_prompt = {
      name = "passkey_prompt",
      default_enabled = false,
      default_variant = "off",
      default_percentage = 0,
      default_roles = {},
   },
   wallet_topup_v2 = {
      name = "wallet_topup_v2",
      default_enabled = false,
      default_variant = "v1",
      default_percentage = 0,
      default_roles = {},
   },
   review_media_upload = {
      name = "review_media_upload",
      default_enabled = false,
      default_variant = "off",
      default_percentage = 0,
      default_roles = { "buyer" },
   },
}

function flags_config.find(name: string): FlagRule
   if name == nil or name == "" then
      return nil
   end

   return flags_config.rules[string.lower(name)]
end

return flags_config
