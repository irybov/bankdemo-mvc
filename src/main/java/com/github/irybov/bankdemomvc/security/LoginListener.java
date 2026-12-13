package com.github.irybov.bankdemomvc.security;

import java.time.OffsetDateTime;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationEvent;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

import com.github.irybov.bankdemomvc.dao.AccountDAO;
import com.github.irybov.bankdemomvc.dao.LoginDAO;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.entity.Login;
import com.github.irybov.bankdemomvc.entity.LoginFailure;
import com.github.irybov.bankdemomvc.entity.LoginFailure.LoginFailureBuilder;
import com.github.irybov.bankdemomvc.entity.LoginSuccess;
import com.github.irybov.bankdemomvc.entity.LoginSuccess.LoginSuccessBuilder;
import com.github.irybov.bankdemomvc.jpa.AccountJPA;
import com.github.irybov.bankdemomvc.jpa.LoginJPA;
import com.github.irybov.bankdemomvc.misc.ImplMode;
import com.github.irybov.bankdemomvc.util.ActiveImpl;
import com.github.irybov.bankdemomvc.util.LoginPolicy;

@Component
public class LoginListener {

    private final LoginJPA loginJPA;
    private final LoginDAO loginDAO;
    private final AccountJPA accountJPA;
    private final AccountDAO accountDAO;
    private final ActiveImpl activeImpl;
    private final TransactionOperations readTx;
    private final TransactionOperations writeTx;

    @Autowired
    public LoginListener(
            LoginJPA loginJPA,
            LoginDAO loginDAO,
            AccountJPA accountJPA,
            AccountDAO accountDAO,
            ActiveImpl activeImpl,
            PlatformTransactionManager txManager
    ) {
        this(loginJPA, loginDAO, accountJPA, accountDAO, activeImpl,
                readOnlyTemplate(txManager), new TransactionTemplate(txManager));
    }

    LoginListener(
            LoginJPA loginJPA,
            LoginDAO loginDAO,
            AccountJPA accountJPA,
            AccountDAO accountDAO,
            ActiveImpl activeImpl,
            TransactionOperations readTx,
            TransactionOperations writeTx
    ) {
        this.loginJPA = loginJPA;
        this.loginDAO = loginDAO;
        this.accountJPA = accountJPA;
        this.accountDAO = accountDAO;
        this.activeImpl = activeImpl;
        this.readTx = readTx;
        this.writeTx = writeTx;
    }

    private static TransactionTemplate readOnlyTemplate(PlatformTransactionManager txManager) {
        TransactionTemplate template = new TransactionTemplate(txManager);
        template.setReadOnly(true);
        return template;
    }

    @EventListener
    public void listen(AbstractAuthenticationEvent event) {
        if (!(event.getSource() instanceof UsernamePasswordAuthenticationToken)) {
            return;
        }
        UsernamePasswordAuthenticationToken token =
                (UsernamePasswordAuthenticationToken) event.getSource();

        String sourceIp = null;
        if (token.getDetails() instanceof WebAuthenticationDetails) {
            sourceIp = ((WebAuthenticationDetails) token.getDetails()).getRemoteAddress();
        }

        ImplMode mode = activeImpl.get();
        Account account = null;
        Object principal = token.getPrincipal();
        if (principal instanceof String) {
            account = loadAccount((String) principal, mode);
        }
        else if (principal instanceof AccountDetails) {
            account = ((AccountDetails) principal).getAccount();
        }

        if (event instanceof AuthenticationFailureBadCredentialsEvent) {
            LoginFailure entry = LoginFailure.builder()
                    .account(account)
                    .sourceIp(sourceIp)
                    .createdAt(OffsetDateTime.now())
                    .build();

            Login failure = saveLogin(entry, mode);
            if (account != null && failure != null && failure.getAccount() != null) {
                lockAccount(account, failure.getAccount().getId(), mode);
            }
        }
        else if (event instanceof AuthenticationSuccessEvent) {
            LoginSuccess entry = LoginSuccess.builder()
                    .account(account)
                    .sourceIp(sourceIp)
                    .createdAt(OffsetDateTime.now())
                    .build();

            saveLoginWithoutResult(entry, mode);
        }
    }

    private Account loadAccount(String phone, ImplMode mode) {
        Account found = readTx.<Account>execute(status -> {
            if (mode == ImplMode.JPA) {
                return accountJPA.findByPhone(phone).orElse(null);
            }
            else if (mode == ImplMode.DAO) {
                return accountDAO.getAccount(phone);
            }
            return null;
        });
        if (found == null) {
            throw new UsernameNotFoundException("User " + phone + " not found");
        }
        return found;
    }

    private Login saveLogin(LoginFailure entry, ImplMode mode) {
        return writeTx.<Login>execute(status -> {
            if (mode == ImplMode.JPA) {
                return loginJPA.saveAndFlush(entry);
            }
            else if (mode == ImplMode.DAO) {
                return loginDAO.saveLogin(entry);
            }
            return null;
        });
    }

    private void saveLoginWithoutResult(LoginSuccess entry, ImplMode mode) {
        writeTx.executeWithoutResult(status -> {
            if (mode == ImplMode.JPA) {
                loginJPA.saveAndFlush(entry);
            }
            else if (mode == ImplMode.DAO) {
                loginDAO.saveLogin(entry);
            }
        });
    }

    private void lockAccount(Account account, int id, ImplMode mode) {
        OffsetDateTime threshold = LoginPolicy.failureWindowStart(OffsetDateTime.now());
        List<LoginFailure> failures = readTx.<List<LoginFailure>>execute(status -> {
            if (mode == ImplMode.JPA) {
                return loginJPA.findRecentFailures(id, threshold);
            }
            else if (mode == ImplMode.DAO) {
                return loginDAO.getByTime(id, threshold);
            }
            return Collections.<LoginFailure>emptyList();
        });

        if (LoginPolicy.shouldLock(failures)) {
            account.setActive(false);
            writeTx.executeWithoutResult(status -> {
                if (mode == ImplMode.JPA) {
                    accountJPA.save(account);
                }
                else if (mode == ImplMode.DAO) {
                    accountDAO.updateAccount(account);
                }
            });
        }
    }
}
