local record IdempotencyClaim
   ok: boolean
   unavailable: boolean
   key: string
   owner: string
   claimed_at_ms: integer
end

return IdempotencyClaim
