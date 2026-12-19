package com.chitfund.auth.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class SecurityEventService {

    private static final Logger log =
            LoggerFactory.getLogger(SecurityEventService.class);

    public void recordEvent(
            String actorId,
            String action,
            String outcome,
            String reason
    ) {

        log.info(
                "SECURITY_EVENT actorId={} action={} outcome={} reason={}",
                actorId,
                action,
                outcome,
                reason
        );
    }
}