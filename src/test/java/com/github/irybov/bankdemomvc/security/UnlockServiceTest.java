package com.github.irybov.bankdemomvc.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.LocalDate;
import java.time.Month;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionTemplate;

import com.github.irybov.bankdemomvc.dao.AccountDAO;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.jpa.AccountJPA;
import com.github.irybov.bankdemomvc.misc.ImplMode;
import com.github.irybov.bankdemomvc.util.ActiveImpl;

@ExtendWith(MockitoExtension.class)
class UnlockServiceTest {

    @Mock
    private AccountJPA accountJPA;
    @Mock
    private AccountDAO accountDAO;
    @Mock
    private TransactionTemplate template;
    @Mock
    private ActiveImpl activeImpl;
    @Mock
    private TransactionStatus txStatus;

    @InjectMocks
    private UnlockService unlockService;

    @BeforeEach
    void setUp() {
        when(template.execute(any())).thenAnswer(invocation -> {
            TransactionCallback<?> callback = invocation.getArgument(0);
            return callback.doInTransaction(txStatus);
        });
    }

    private void stubExecuteWithoutResult() {
        doAnswer(invocation -> {
            Consumer<TransactionStatus> action = invocation.getArgument(0);
            action.accept(txStatus);
            return null;
        }).when(template).executeWithoutResult(any());
    }

    @Test
    void unlockJpa_whenNoLockedAccounts_doesNotSave() {
        when(activeImpl.get()).thenReturn(ImplMode.JPA);
        when(accountJPA.findByIsActiveAndUpdatedAtIsBefore(eq(false), any(OffsetDateTime.class)))
                .thenReturn(List.of());

        unlockService.unlock();

        verify(accountJPA, never()).saveAll(any());
        verifyNoInteractions(accountDAO);
        assertThat(template.isReadOnly()).isFalse();
    }

    @Test
    void unlockDao_whenNoLockedAccounts_doesNotBatchUpdate() {
        when(activeImpl.get()).thenReturn(ImplMode.DAO);
        when(accountDAO.getByTime(eq(false), any(OffsetDateTime.class)))
                .thenReturn(List.of());

        unlockService.unlock();

        verify(accountDAO, never()).batchUpdate(any(), any());
        verifyNoInteractions(accountJPA);
        assertThat(template.isReadOnly()).isFalse();
    }

    @Test
    void unlockJpa_whenLockedAccountsExist_activatesAndSavesAll() {
        stubExecuteWithoutResult();
        List<Account> locked = sampleAccounts();
        when(activeImpl.get()).thenReturn(ImplMode.JPA);
        when(accountJPA.findByIsActiveAndUpdatedAtIsBefore(eq(false), any(OffsetDateTime.class)))
                .thenReturn(locked);

        unlockService.unlock();

//        assertThat(locked).allMatch(Account::isActive);
        verify(accountJPA).batchUnlock(eq(Arrays.asList(null, null, null, null)), any(OffsetDateTime.class));
        verifyNoInteractions(accountDAO);
    }

    @Test
    void unlockDao_whenLockedAccountsExist_runsBatchUpdate() {
        stubExecuteWithoutResult();
        List<Account> locked = sampleAccounts();
        when(activeImpl.get()).thenReturn(ImplMode.DAO);
        when(accountDAO.getByTime(eq(false), any(OffsetDateTime.class)))
                .thenReturn(locked);

        unlockService.unlock();

        verify(accountDAO).batchUpdate(locked, Arrays.asList(null, null, null, null));
        verifyNoInteractions(accountJPA);
    }

    private List<Account> sampleAccounts() {
        return Arrays.asList(
                new Account("Kylie", "Bunbury", "4444444444", "bunbury@greenmail.io",
                        LocalDate.of(1989, Month.JANUARY, 30), "blackmamba", false),
                new Account("Kae", "Yukawa", "1111111111", "yukawa@greenmail.io",
                        LocalDate.of(1985, Month.AUGUST, 31), "supervixen", false),
                new Account("Hannah", "Waddingham", "2222222222", "waddingham@greenmail.io",
                        LocalDate.of(1974, Month.JULY, 28), "bustyblonde", false),
                new Account("Ella", "Hughes", "3333333333", "hughes@greenmail.io",
                        LocalDate.of(1995, Month.JUNE, 13), "gingerchick", false)
        );
    }
}