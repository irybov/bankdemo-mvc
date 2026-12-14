package com.github.irybov.bankdemomvc.security;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Async;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

import com.github.irybov.bankdemomvc.dao.AccountDAO;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.jpa.AccountJPA;
import com.github.irybov.bankdemomvc.misc.ImplMode;
import com.github.irybov.bankdemomvc.util.ActiveImpl;
import com.github.irybov.bankdemomvc.util.UnlockPolicy;

@EnableAsync
@Service
public class UnlockService {

    private final AccountJPA jpa;
    private final AccountDAO dao;
    private final ActiveImpl activeImpl;
    private final TransactionOperations readTx;
    private final TransactionOperations writeTx;

    @Autowired
    public UnlockService(
            AccountJPA jpa,
            AccountDAO dao,
            ActiveImpl activeImpl,
            PlatformTransactionManager txManager
    ){
        this(jpa, dao, activeImpl, readOnlyTemplate(txManager), new TransactionTemplate(txManager));
    }

    UnlockService(
            AccountJPA jpa,
            AccountDAO dao,
            ActiveImpl activeImpl,
            TransactionOperations readTx,
            TransactionOperations writeTx
    ) {
        this.jpa = jpa;
        this.dao = dao;
        this.activeImpl = activeImpl;
        this.readTx = readTx;
        this.writeTx = writeTx;
    }

    private static TransactionTemplate readOnlyTemplate(PlatformTransactionManager txManager) {
        TransactionTemplate template = new TransactionTemplate(txManager);
        template.setReadOnly(true);
        return template;
    }

    @Async("schedulerTaskExecutor")
    @Scheduled(fixedRate = 1, initialDelay = 1, timeUnit = TimeUnit.MINUTES)
    public void unlock() {
    	
        ImplMode mode = activeImpl.get();
        OffsetDateTime threshold = UnlockPolicy.unlockThreshold(OffsetDateTime.now());

        List<Account> locked = readTx.<List<Account>>execute(status -> {
            if (mode == ImplMode.JPA) {
                return jpa.findByIsActiveAndUpdatedAtIsBefore(false, threshold);
            }
            else if (mode == ImplMode.DAO) {
                return dao.getByTime(false, threshold);
            }
            return Collections.emptyList();
        });

        if (!UnlockPolicy.hasAccountsToUnlock(locked)) return;

        List<Account> accounts = new ArrayList<>(locked);
        OffsetDateTime now = OffsetDateTime.now();
        List<Integer> ids = accounts.stream().map(Account::getId).toList();
        
        writeTx.executeWithoutResult(status -> {
            if (mode == ImplMode.JPA) {
            	jpa.batchUnlock(ids, now);
            }
            else if (mode == ImplMode.DAO) {
                dao.batchUpdate(accounts, ids);
            }
        });
    }
}
