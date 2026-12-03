local record WaitingRoomResult
   active: boolean
   admitted: boolean
   unavailable: boolean
   position: integer
   ahead: integer
   total_queued: integer
   poll_after_seconds: integer
   expires_in_seconds: integer
end

return WaitingRoomResult
