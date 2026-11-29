local record IdempotencyClaim
   ok: boolean
   unavailable: boolean
   key: string
   owner: string
end

return IdempotencyClaim
