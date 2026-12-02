local record TurnstileState
   configured: boolean
   enabled: boolean
   routes: {string}
   reason: string
   updatedAt: string
   updatedBy: string
   expiresAt: string
end

return TurnstileState
