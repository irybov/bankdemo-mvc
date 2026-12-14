package com.github.irybov.bankdemomvc.dao;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import java.time.LocalDate;
import java.time.Month;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import javax.persistence.EntityManager;
//import javax.persistence.NoResultException;
import javax.persistence.PersistenceContext;
import javax.persistence.PersistenceException;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
//import org.junit.jupiter.api.MethodOrderer.OrderAnnotation;
//import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
//import org.junit.jupiter.api.TestMethodOrder;
import org.mockito.InjectMocks;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.boot.test.autoconfigure.orm.jpa.TestEntityManager;
import org.springframework.context.annotation.Import;
import org.springframework.test.util.ReflectionTestUtils;

import com.github.irybov.bankdemomvc.dao.AccountDAO;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.security.Role;

@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@DataJpaTest
@Import(AccountDAO.class)
class AccountDAOTest {

    private static final String OLD_PHONE = "0000000000";
    private static final String NEW_PHONE = "9999999999";

//    @PersistenceContext
//    private EntityManager entityManager;
	@Autowired
	private TestEntityManager entityManager;

    @Autowired
    private AccountDAO accountDAO;

    private Account admin;

    @BeforeEach
    void setUp() {
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}bills").executeUpdate();
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}roles").executeUpdate();
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}accounts").executeUpdate();

        admin = new Account("Admin", "Adminov", OLD_PHONE, "adminov@greenmail.io",
                LocalDate.of(2001, Month.JANUARY, 1), "superadmin", true);
        admin.addRole(Role.ADMIN);
        accountDAO.saveAccount(admin);
        flushAndClear();
    }

    @Test
    void checkPhonePresence() {
        assertThat(accountDAO.getPhone(OLD_PHONE)).contains(OLD_PHONE);
        assertThat(accountDAO.getPhone(NEW_PHONE)).isEmpty();
    }

    @Test
    void searchByPhone() {
        assertThat(accountDAO.getAccount(OLD_PHONE)).isEqualTo(admin);
        assertThat(accountDAO.getWithBills(OLD_PHONE)).isEqualTo(admin);
    }

    @Test
    void updateDetachedAccount_persistsChangesAndSetsUpdatedAt() {
        Account detached = accountDAO.getAccount(OLD_PHONE);
        flushAndClear();

        detached.setPhone(NEW_PHONE);
        detached.setActive(false);
        accountDAO.updateAccount(detached);
        flushAndClear();

        Account reloaded = accountDAO.getAccount(NEW_PHONE);
        assertThat(reloaded).isNotNull();
        assertThat(reloaded.isActive()).isFalse();
        assertThat(reloaded.getUpdatedAt()).isNotNull();
    }

    @Test
    void getAll_returnsOnlyClientsOrderedById() {
        Account first = client("Kae", "Yukawa", "1111111111", "yukawa@greenmail.io", true);
        Account second = client("Hannah", "Waddingham", "2222222222", "waddingham@greenmail.io", true);
        Account anotherAdmin = new Account("Ella", "Hughes", "3333333333", "hughes@greenmail.io",
                LocalDate.of(1995, Month.JUNE, 13), "pass3", true);
        anotherAdmin.addRole(Role.ADMIN);

        accountDAO.saveAccount(first);
        accountDAO.saveAccount(second);
        accountDAO.saveAccount(anotherAdmin);
        flushAndClear();

        List<Account> clients = accountDAO.getAll();
        assertThat(clients)
                .extracting(Account::getId)
                .containsExactly(first.getId(), second.getId());
    }

    @Test
    void duplicatePhone_throwsPersistenceExceptionOnFlush() {
        Account duplicate = client("Dup", "User", OLD_PHONE, "dup@greenmail.io", true);

        assertThatExceptionOfType(PersistenceException.class).isThrownBy(() -> {
            accountDAO.saveAccount(duplicate);
            entityManager.flush();
        });
    }

    @Test
    void batchUpdateDetachedAccounts_activatesAndUpdatesTimestamp() {
        List<Account> disabled = Arrays.asList(
                client("Kylie", "Bunbury", "4444444444", "bunbury@greenmail.io", false),
                client("Kae", "Yukawa", "1111111111", "yukawa@greenmail.io", false),
                client("Hannah", "Waddingham", "2222222222", "waddingham@greenmail.io", false),
                client("Ella", "Hughes", "3333333333", "hughes@greenmail.io", false)
        );
        disabled.forEach(accountDAO::saveAccount);
        flushAndClear();

        entityManager.getEntityManager().createNativeQuery(
                "UPDATE {h-schema}accounts SET updated_at = :ts WHERE is_active = false")
                .setParameter("ts", OffsetDateTime.now().minusMinutes(5L))
                .executeUpdate();
        flushAndClear();

        OffsetDateTime threshold = OffsetDateTime.now().minusMinutes(1L);
        List<Account> locked = accountDAO.getByTime(false, threshold);
        List<Integer> ids = locked.stream().map(Account::getId).toList();
        assertThat(locked).hasSize(4);

        flushAndClear();

        accountDAO.batchUpdate(locked, ids);
        flushAndClear();

        assertThat(accountDAO.getByTime(false, threshold)).isEmpty();
        assertThat(accountDAO.getAll())
                .hasSize(4)
                .allMatch(Account::isActive)
                .allMatch(acc -> acc.getUpdatedAt() != null);
    }

    private Account client(String name, String surname, String phone, String email, boolean active) {
        Account acc = new Account(name, surname, phone, email,
                LocalDate.of(1990, Month.JANUARY, 1), "secret", active);
        acc.addRole(Role.CLIENT);
        return acc;
    }

    private void flushAndClear() {
        entityManager.flush();
        entityManager.clear();
    }
}
