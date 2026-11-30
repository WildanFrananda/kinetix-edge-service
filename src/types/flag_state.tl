local record FlagState
   name: string
   enabled: boolean
   variant: string
   percentage: integer
   principals: {string}
   roles: {string}
   minAppVersion: string
   reason: string
   updatedAt: string
   updatedBy: string
   expiresAt: string
end

return FlagState
