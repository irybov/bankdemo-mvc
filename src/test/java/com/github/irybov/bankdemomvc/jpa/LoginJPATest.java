package com.github.irybov.bankdemomvc.jpa;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.time.Month;
import java.time.OffsetDateTime;
import java.util.List;

import javax.persistence.EntityManager;
import javax.persistence.PersistenceContext;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.boot.test.autoconfigure.orm.jpa.TestEntityManager;

import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.entity.Login;
import com.github.irybov.bankdemomvc.entity.LoginFailure;
import com.github.irybov.bankdemomvc.entity.LoginSuccess;

@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@DataJpaTest
class LoginJPATest {

//    @PersistenceContext
//    private EntityManager entityManager;
	@Autowired
	private TestEntityManager entityManager;

    @Autowired
    private LoginJPA loginJPA;

    @Autowired
    private AccountJPA accountJPA;

    private Account account;

    @BeforeEach
    void setUp() {
        loginJPA.deleteAllInBatch();
//        entityManager.createNativeQuery("DELETE FROM {h-schema}bills").executeUpdate();
//        entityManager.createNativeQuery("DELETE FROM {h-schema}roles").executeUpdate();
//        entityManager.createNativeQuery("DELETE FROM {h-schema}accounts").executeUpdate();

        account = accountJPA.saveAndFlush(new Account(
                "Kylie", "Bunbury", "4444444444", "bunbury@greenmail.io",
                LocalDate.of(1989, Month.JANUARY, 30), "blackmamba", true
        ));
        entityManager.clear();
    }

    @Test
    void findByAccountIdAndCreatedAtIsAfter_returnsOnlyRecentFailures() {
        OffsetDateTime now = OffsetDateTime.now();

        loginJPA.save(LoginSuccess.builder()
                .account(account)
                .sourceIp("127.0.0.1")
                .createdAt(now)
                .build());

        loginJPA.save(LoginFailure.builder()
                .account(account)
                .sourceIp("127.0.0.1")
                .createdAt(now.minusHours(2L))
                .build());

        for (int i = 0; i < 3; i++) {
            loginJPA.save(LoginFailure.builder()
                    .account(account)
                    .sourceIp("127.0.0.1")
                    .createdAt(now.minusMinutes(10L))
                    .build());
        }
        flushAndClear();

        List<LoginFailure> recent =loginJPA.findRecentFailures(account.getId(), now.minusHours(1L));
        assertThat((List<? extends Login>) recent).hasSize(3);
//        assertThat((List<? extends Login>) recent).allMatch(item -> item instanceof LoginFailure);
    }

    private void flushAndClear() {
        entityManager.flush();
        entityManager.clear();
    }
}