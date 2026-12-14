package com.github.irybov.bankdemomvc.dao;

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
import org.springframework.context.annotation.Import;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.entity.Bill;

@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@DataJpaTest
@Import(BillDAO.class)
class BillDAOTest {

//    @PersistenceContext
//    private EntityManager entityManager;
	@Autowired
	private TestEntityManager entityManager;

    @Autowired
    private BillDAO billDAO;

    @Autowired
    private PlatformTransactionManager txManager;

    private Account account;
    private Bill bill;

    @BeforeEach
    void setUp() {
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}bills").executeUpdate();
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}roles").executeUpdate();
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}accounts").executeUpdate();

        account = new Account("Kylie", "Bunbury", "4444444444", "bunbury@greenmail.io",
                LocalDate.of(1989, Month.JANUARY, 30), "blackmamba", true);
        entityManager.persist(account);

        bill = new Bill("SEA", true, account);
        billDAO.saveBill(bill);
        flushAndClear();
    }

    @Test
    void getByOwner_returnsOwnerBills() {
        List<Bill> bills = billDAO.getByOwner(account.getId());
        assertThat(bills).hasSize(1);
        assertThat(bills.get(0).getId()).isEqualTo(bill.getId());
    }

    @Test
    void updateDetachedBill_persistsNewBalance() {
        Bill detached = billDAO.getBill(bill.getId());
        flushAndClear();

        detached.setBalance(detached.getBalance().add(BigDecimal.valueOf(9.99)));
        billDAO.updateBill(detached);
        flushAndClear();

        Bill reloaded = billDAO.getBill(bill.getId());
        assertThat(reloaded).isNotNull();
        assertThat(reloaded.getBalance()).isEqualByComparingTo("9.99");
    }

    @Test
    void deleteBill_removesRecordAndHandlesMissingId() {
        billDAO.deleteBill(bill.getId());
        flushAndClear();

        assertThat(billDAO.getAll()).isEmpty();
        assertThat(billDAO.getByOwner(account.getId())).isEmpty();

        billDAO.deleteBill(bill.getId());
    }

    @Test
    void getBillForUpdateBlocksSecondTransaction() throws Exception {
        TransactionTemplate requiresNew = new TransactionTemplate(txManager);
        requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

        int lockedBillId = requiresNew.execute(status -> {
            Account acc = new Account("Kylie", "Bunbury", "5555555555", "lock@greenmail.io",
                    LocalDate.of(1989, Month.JANUARY, 30), "blackmamba", true);
            entityManager.persist(acc);
            Bill b = new Bill("SEA", true, acc);
            billDAO.saveBill(b);
            entityManager.flush();
            return b.getId();
        });

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch locked = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);

        try {
            Future<?> holder = pool.submit(() -> requiresNew.executeWithoutResult(status -> {
                assertThat(billDAO.getBillForUpdate(lockedBillId)).isNotNull();
                locked.countDown();
                try {
                    assertThat(release.await(5, TimeUnit.SECONDS)).isTrue();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException(e);
                }
            }));

            assertThat(locked.await(5, TimeUnit.SECONDS)).isTrue();

            Future<?> waiter = pool.submit(() -> requiresNew.executeWithoutResult(status ->
                    assertThat(billDAO.getBillForUpdate(lockedBillId)).isNotNull()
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