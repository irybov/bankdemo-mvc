package com.github.irybov.bankdemomvc.jpa;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.AssertionsForClassTypes.assertThat;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.entity.Bill;
import com.github.irybov.bankdemomvc.jpa.AccountJPA;
import com.github.irybov.bankdemomvc.jpa.BillJPA;

@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DataJpaTest
//@EnableJpaRepositories(basePackageClasses = {BillJPA.class, AccountJPA.class})
//@EntityScan(basePackageClasses = {Bill.class, Account.class})
class BillJPATest {
	
    @Autowired
    private TransactionTemplate template;

	@Autowired
	private AccountJPA accountJPA;
	@Autowired
	private BillJPA billJPA;
	
	private Bill bill;
	private Account account;
	
	@BeforeAll
	void prepare() {
		
		account = new Account
				("Kylie", "Bunbury", "4444444444", "bunbury@greenmail.io", LocalDate.of(1989, 01, 30), "blackmamba", true);
		bill = new Bill("SEA", true, account);
		
		template.executeWithoutResult(status ->  {
			billJPA.deleteAll();
			billJPA.save(bill);
			accountJPA.save(account);
		});
	}

	@Test
	void multi_test() {
		
		int id = bill.getId();
		Optional<Bill> fromDB = billJPA.findById(id);
		assertThat(fromDB.get()).isEqualTo(bill);
		fromDB.get().setBalance(fromDB.get().getBalance().add(BigDecimal.valueOf(9.99)));
		billJPA.save(fromDB.get());
		Optional<Bill> updated = billJPA.findById(id);
		assertThat(updated.get().getBalance()).isEqualTo(BigDecimal.valueOf(9.99));
		assertThat(updated.get()).isEqualTo(fromDB.get());
		billJPA.deleteById(id);
		List<Bill> bills = billJPA.findAll();
		assertThat(bills.size()).isEqualTo(0);
		
		bills = billJPA.findByOwnerId(4);
		assertThat(bills.size()).isEqualTo(0);
	}
	
	@Test
	void findByIdForUpdateBlocksSecondTransaction() throws Exception {
		int id = bill.getId();
		ExecutorService pool = Executors.newFixedThreadPool(2);
//		ExecutorService pool = Executors.newSingleThreadExecutor();
		CountDownLatch locked = new CountDownLatch(1);
		CountDownLatch release = new CountDownLatch(1);

		TransactionTemplate requiresNew = new TransactionTemplate(template.getTransactionManager());
		requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

		try {
			Future<?> holder = pool.submit(() -> requiresNew.executeWithoutResult(status -> {
				assertThat(billJPA.findByIdForUpdate(id)).isPresent();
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
					assertThat(billJPA.findByIdForUpdate(id)).isPresent()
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
		}
	}

    @AfterAll
    void clear() {
    	bill = null;
    	template.executeWithoutResult(status ->  {accountJPA.deleteById(account.getId());});
    	account = null;
    }
	
}
