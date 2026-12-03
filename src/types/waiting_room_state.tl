local record WaitingRoomState
   enabled: boolean
   ratePerMinute: integer
   queueTtlSeconds: integer
   admissionTtlSeconds: integer
   reason: string
   updatedAt: string
   updatedBy: string
   expiresAt: string
end

return WaitingRoomState
