package com.github.irybov.bankdemomvc.misc;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.session.HttpSessionDestroyedEvent;

@ExtendWith(MockitoExtension.class)
class SessionSseCleanupListenerTest {

    @Mock
    private SseNotificationRegistry registry;
    @InjectMocks
    private SessionSseCleanupListener listener;

    @Test
    void completesEmitterForAuthenticatedUser() {
        MockHttpSession session = new MockHttpSession();
        Authentication auth = new UsernamePasswordAuthenticationToken(
                "1111111111",
                "N/A",
                AuthorityUtils.createAuthorityList("ROLE_CLIENT")
        );
        session.setAttribute(
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(auth)
        );

        listener.onSessionDestroyed(new HttpSessionDestroyedEvent(session));

        verify(registry).complete("1111111111");
    }

    @Test
    void ignoresSessionWithoutAuthentication() {
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl()
        );

        listener.onSessionDestroyed(new HttpSessionDestroyedEvent(session));

        verifyNoInteractions(registry);
    }
}
