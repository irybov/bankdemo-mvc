package com.github.irybov.bankdemomvc.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.LocalDate;
import java.time.Month;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Optional;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationEvent;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

import com.github.irybov.bankdemomvc.dao.AccountDAO;
import com.github.irybov.bankdemomvc.dao.LoginDAO;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.entity.LoginFailure;
import com.github.irybov.bankdemomvc.entity.LoginSuccess;
import com.github.irybov.bankdemomvc.jpa.AccountJPA;
import com.github.irybov.bankdemomvc.jpa.LoginJPA;
import com.github.irybov.bankdemomvc.misc.ImplMode;
import com.github.irybov.bankdemomvc.util.ActiveImpl;

@ExtendWith(MockitoExtension.class)
class LoginListenerTest {

    @Mock
    private LoginJPA loginJPA;
    @Mock
    private LoginDAO loginDAO;
    @Mock
    private AccountJPA accountJPA;
    @Mock
    private AccountDAO accountDAO;
    @Mock
    private ActiveImpl activeImpl;

    private LoginListener listener;

    @BeforeEach
    void setUp() {
        TransactionOperations immediateTx = new TransactionOperations() {
            @Override
            public <T> T execute(TransactionCallback<T> action) {
                return action.doInTransaction(new SimpleTransactionStatus());
            }
        };
        listener = new LoginListener(
                loginJPA, loginDAO, accountJPA, accountDAO,
                activeImpl, immediateTx, immediateTx
        );
    }

    @Test
    void badCredentials_jpa_locksAccountAfterThreeFailures() {
        Account account = sampleAccount(42);
        when(activeImpl.get()).thenReturn(ImplMode.JPA);
        when(accountJPA.findByPhone("4444444444")).thenReturn(Optional.of(account));
        when(loginJPA.saveAndFlush(any(LoginFailure.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(loginJPA.findByAccountIdAndCreatedAtIsAfter(eq(42), any(OffsetDateTime.class)))
                .thenReturn(Arrays.asList(
                        LoginFailure.builder().build(),
                        LoginFailure.builder().build(),
                        LoginFailure.builder().build()
                ));

        AbstractAuthenticationEvent event = new AuthenticationFailureBadCredentialsEvent(
                authToken("4444444444", "127.0.0.1"),
                new BadCredentialsException("bad")
        );

        listener.listen(event);

        assertThat(account.isActive()).isFalse();
        verify(accountJPA).save(account);
        verifyNoInteractions(loginDAO, accountDAO);
    }

    @Test
    void badCredentials_jpa_missingUser_throws() {
        when(activeImpl.get()).thenReturn(ImplMode.JPA);
        when(accountJPA.findByPhone("4444444444")).thenReturn(Optional.empty());

        AbstractAuthenticationEvent event = new AuthenticationFailureBadCredentialsEvent(
                authToken("4444444444", "127.0.0.1"),
                new BadCredentialsException("bad")
        );

        assertThatThrownBy(() -> listener.listen(event))
                .isInstanceOf(UsernameNotFoundException.class);
        verifyNoInteractions(loginJPA, loginDAO, accountDAO);
    }

    @Test
    void authSuccess_dao_savesLoginWithoutLocking() {
        Account account = sampleAccount(7);
        when(activeImpl.get()).thenReturn(ImplMode.DAO);
        when(accountDAO.getAccount("4444444444")).thenReturn(account);

        AbstractAuthenticationEvent event =
                new AuthenticationSuccessEvent(authToken("4444444444", "10.0.0.5"));

        listener.listen(event);

        assertThat(account.isActive()).isTrue();
        verify(loginDAO).saveLogin(any(LoginSuccess.class));
        verify(accountDAO, never()).updateAccount(any());
        verifyNoInteractions(loginJPA, accountJPA);
    }
    
    @Test
    void badCredentials_jpa_doesNotLockWhenTwoFailures() {
        Account account = sampleAccount(42);
        when(activeImpl.get()).thenReturn(ImplMode.JPA);
        when(accountJPA.findByPhone("4444444444")).thenReturn(Optional.of(account));
        when(loginJPA.saveAndFlush(any(LoginFailure.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(loginJPA.findByAccountIdAndCreatedAtIsAfter(eq(42), any(OffsetDateTime.class)))
                .thenReturn(Arrays.asList(
                        LoginFailure.builder().build(),
                        LoginFailure.builder().build()
                ));

        AbstractAuthenticationEvent event = new AuthenticationFailureBadCredentialsEvent(
                authToken("4444444444", "127.0.0.1"),
                new BadCredentialsException("bad")
        );

        listener.listen(event);

        assertThat(account.isActive()).isTrue();
        verify(accountJPA, never()).save(any());
        verifyNoInteractions(loginDAO, accountDAO);
    }

    @Test
    void badCredentials_dao_locksAccountAfterThreeFailures() {
        Account account = sampleAccount(7);
        when(activeImpl.get()).thenReturn(ImplMode.DAO);
        when(accountDAO.getAccount("4444444444")).thenReturn(account);
        when(loginDAO.saveLogin(any(LoginFailure.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(loginDAO.getByTime(eq(7), any(OffsetDateTime.class)))
                .thenReturn(Arrays.asList(
                        LoginFailure.builder().build(),
                        LoginFailure.builder().build(),
                        LoginFailure.builder().build()
                ));

        AbstractAuthenticationEvent event = new AuthenticationFailureBadCredentialsEvent(
                authToken("4444444444", "127.0.0.1"),
                new BadCredentialsException("bad")
        );

        listener.listen(event);

        assertThat(account.isActive()).isFalse();
        verify(accountDAO).updateAccount(account);
        verifyNoInteractions(loginJPA, accountJPA);
    }

    @Test
    void badCredentials_dao_missingUser_throws() {
        when(activeImpl.get()).thenReturn(ImplMode.DAO);
        when(accountDAO.getAccount("4444444444")).thenReturn(null);

        AbstractAuthenticationEvent event = new AuthenticationFailureBadCredentialsEvent(
                authToken("4444444444", "127.0.0.1"),
                new BadCredentialsException("bad")
        );

        assertThatThrownBy(() -> listener.listen(event))
                .isInstanceOf(UsernameNotFoundException.class);
        verifyNoInteractions(loginJPA, loginDAO, accountJPA);
    }

    @Test
    void authSuccess_jpa_savesLoginWithoutLocking() {
        Account account = sampleAccount(42);
        when(activeImpl.get()).thenReturn(ImplMode.JPA);
        when(accountJPA.findByPhone("4444444444")).thenReturn(Optional.of(account));

        AbstractAuthenticationEvent event =
                new AuthenticationSuccessEvent(authToken("4444444444", "10.0.0.5"));

        listener.listen(event);

        assertThat(account.isActive()).isTrue();
        verify(loginJPA).saveAndFlush(any(LoginSuccess.class));
        verify(accountJPA, never()).save(any());
        verifyNoInteractions(loginDAO, accountDAO);
    }

    private UsernamePasswordAuthenticationToken authToken(String phone, String ip) {
        UsernamePasswordAuthenticationToken token =
                new UsernamePasswordAuthenticationToken(phone, "secret");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr(ip);
        token.setDetails(new WebAuthenticationDetails(request));
        return token;
    }

    private Account sampleAccount(int id) {
        Account account = new Account("Kylie", "Bunbury", "4444444444", "bunbury@greenmail.io",
                LocalDate.of(1989, Month.JANUARY, 30), "blackmamba", true);
        account.setId(id);
        return account;
    }
}
