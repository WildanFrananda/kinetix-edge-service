local record CanaryState
   service: string
   enabled: boolean
   percentage: integer
   principals: {string}
   variant: string
   reason: string
   updatedAt: string
   updatedBy: string
   expiresAt: string
end

return CanaryState
