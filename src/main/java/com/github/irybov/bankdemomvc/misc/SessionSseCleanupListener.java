package com.github.irybov.bankdemomvc.misc;

import java.util.Objects;

import org.springframework.context.event.EventListener;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.session.HttpSessionDestroyedEvent;
import org.springframework.stereotype.Component;

import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class SessionSseCleanupListener {

    private final SseNotificationRegistry registry;

    @EventListener
    public void onSessionDestroyed(HttpSessionDestroyedEvent event) {
        event.getSecurityContexts().stream()
                .map(SecurityContext::getAuthentication)
                .filter(Objects::nonNull)
                .map(Authentication::getName)
                .forEach(registry::complete);
    }
}
