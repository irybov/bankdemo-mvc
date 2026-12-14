package com.github.irybov.bankdemomvc.jpa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.time.Month;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import javax.persistence.EntityManager;
import javax.persistence.PersistenceContext;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.boot.test.autoconfigure.orm.jpa.TestEntityManager;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.entity.Bill;

@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@DataJpaTest
class BillJPATest {

//    @PersistenceContext
//    private EntityManager entityManager;
	@Autowired
	private TestEntityManager entityManager;

    @Autowired
    private AccountJPA accountJPA;

    @Autowired
    private BillJPA billJPA;

    @Autowired
    private PlatformTransactionManager txManager;

    private Account account;
    private Bill bill;

    @BeforeEach
    void setUp() {
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}bills").executeUpdate();
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}roles").executeUpdate();
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}accounts").executeUpdate();

        account = accountJPA.save(new Account(
                "Kylie", "Bunbury", "4444444444", "bunbury@greenmail.io",
                LocalDate.of(1989, Month.JANUARY, 30), "blackmamba", true
        ));
        bill = billJPA.save(new Bill("SEA", true, account));
        flushAndClear();
    }

    @Test
    void findByOwnerId_returnsOwnerBills() {
        List<Bill> bills = billJPA.findByOwnerId(account.getId());
        assertThat(bills).hasSize(1);
        org.assertj.core.api.AssertionsForClassTypes.assertThat(bills.get(0).getId()).isEqualTo(bill.getId());
    }

    @Test
    void updateDetachedBill_persistsNewBalance() {
        Bill detached = billJPA.findById(bill.getId()).orElseThrow(AssertionError::new);
        flushAndClear();

        detached.setBalance(detached.getBalance().add(BigDecimal.valueOf(9.99)));
        billJPA.saveAndFlush(detached);
        entityManager.clear();

        Bill reloaded = billJPA.findById(bill.getId()).orElseThrow(AssertionError::new);
        org.assertj.core.api.AssertionsForClassTypes.assertThat(reloaded.getBalance()).isEqualByComparingTo("9.99");
    }

    @Test
    void deleteById_removesRecord() {
        billJPA.deleteById(bill.getId());
        flushAndClear();

        assertThat(billJPA.findAll()).isEmpty();
        assertThat(billJPA.findByOwnerId(account.getId())).isEmpty();
    }

    @Test
    void findByIdForUpdateBlocksSecondTransaction() throws Exception {
        TransactionTemplate requiresNew = new TransactionTemplate(txManager);
        requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

        int lockedBillId = requiresNew.execute(status -> {
            Account acc = accountJPA.save(new Account(
                    "Kylie", "Bunbury", "5555555555", "lock@greenmail.io",
                    LocalDate.of(1989, Month.JANUARY, 30), "blackmamba", true
            ));
            Bill saved = billJPA.saveAndFlush(new Bill("SEA", true, acc));
            return saved.getId();
        });

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch locked = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);

        try {
            Future<?> holder = pool.submit(() -> requiresNew.executeWithoutResult(status -> {
            	org.assertj.core.api.AssertionsForClassTypes.assertThat(billJPA.findByIdForUpdate(lockedBillId)).isPresent();
                locked.countDown();
                try {
                	org.assertj.core.api.AssertionsForClassTypes.assertThat(release.await(5, TimeUnit.SECONDS)).isTrue();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException(e);
                }
            }));

            org.assertj.core.api.AssertionsForClassTypes.assertThat(locked.await(5, TimeUnit.SECONDS)).isTrue();

            Future<?> waiter = pool.submit(() -> requiresNew.executeWithoutResult(status ->
            org.assertj.core.api.AssertionsForClassTypes.assertThat(billJPA.findByIdForUpdate(lockedBillId)).isPresent()
            ));

            assertThatThrownBy(() -> waiter.get(250, TimeUnit.MILLISECONDS))
                    .isInstanceOf(TimeoutException.class);

            release.countDown();
            holder.get(5, TimeUnit.SECONDS);
            waiter.get(5, TimeUnit.SECONDS);
        } finally {
            release.countDown();
            pool.shutdownNow();
            requiresNew.executeWithoutResult(status -> {
                Bill b = entityManager.find(Bill.class, lockedBillId);
                if (b != null) {
                    Account acc = b.getOwner();
                    entityManager.remove(b);
                    if (acc != null) {
                        entityManager.remove(acc);
                    }
                }
            });
        }
    }

    private void flushAndClear() {
        entityManager.flush();
        entityManager.clear();
    }
}