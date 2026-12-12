package com.github.irybov.bankdemomvc.dao;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.AssertionsForClassTypes.assertThat;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import javax.persistence.EntityManager;
import javax.persistence.PersistenceContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.mockito.InjectMocks;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import com.github.irybov.bankdemomvc.dao.BillDAO;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.entity.Bill;

@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DataJpaTest
class BillDAOTest {
	
	@PersistenceContext
	private EntityManager entityManager;
	@InjectMocks
	private BillDAO billDAO;
	
	private Bill bill;
	private Account account;
	
	@Autowired
	private TransactionTemplate template;
	
	@BeforeAll
	void prepare() {
		ReflectionTestUtils.setField(billDAO, "entityManager", entityManager);
	}
	
	@BeforeEach
	void set_up() {
		entityManager.createNativeQuery("DELETE FROM {h-schema}bills").executeUpdate();
		account = new Account
				("Kylie", "Bunbury", "4444444444", "bunbury@greenmail.io", LocalDate.of(1989, 01, 30), "blackmamba", true);
		entityManager.persist(account);
		bill = new Bill("SEA", true, account);
		billDAO.saveBill(bill);
	}

	@Test
	void multi_test() {
		
		int id = bill.getId();
		Bill fromDB = billDAO.getBill(id);
		assertThat(fromDB).isEqualTo(bill);
		fromDB.setBalance(fromDB.getBalance().add(BigDecimal.valueOf(9.99)));
		billDAO.updateBill(fromDB);
		Bill updated = billDAO.getBill(id);
		assertThat(updated.getBalance()).isEqualTo(BigDecimal.valueOf(9.99));
		assertThat(updated).isEqualTo(fromDB);
		billDAO.deleteBill(id);
		List<Bill> bills = billDAO.getAll();
		assertThat(bills.size()).isEqualTo(0);
		
		bills = billDAO.getByOwner(4);
		assertThat(bills.size()).isEqualTo(0);
	}
	
	@Test
	void getBillForUpdateBlocksSecondTransaction() throws Exception {
		TransactionTemplate requiresNew = new TransactionTemplate(template.getTransactionManager());
		requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

		int lockedBillId = requiresNew.execute(status -> {
			Account acc = new Account(
					"Kylie", "Bunbury", "5555555555", "lock@greenmail.io",
					LocalDate.of(1989, 1, 30), "blackmamba", true);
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
		}
		finally {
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
	
    @AfterEach
    void tear_down() {
    	entityManager.clear();
    	bill = null;
    	account = null;
    }

}
