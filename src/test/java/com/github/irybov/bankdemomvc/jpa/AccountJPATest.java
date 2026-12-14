package com.github.irybov.bankdemomvc.jpa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import java.time.LocalDate;
import java.time.Month;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import javax.persistence.EntityManager;
import javax.persistence.PersistenceContext;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.boot.test.autoconfigure.orm.jpa.TestEntityManager;
import org.springframework.dao.DataIntegrityViolationException;

import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.security.Role;

@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@DataJpaTest
class AccountJPATest {

    private static final String OLD_PHONE = "0000000000";
    private static final String NEW_PHONE = "9999999999";

//    @PersistenceContext
//    private EntityManager entityManager;
	@Autowired
	private TestEntityManager entityManager;

    @Autowired
    private AccountJPA accountJPA;

    private Account admin;

    @BeforeEach
    void setUp() {
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}bills").executeUpdate();
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}roles").executeUpdate();
        entityManager.getEntityManager().createNativeQuery("DELETE FROM {h-schema}accounts").executeUpdate();

        admin = new Account("Admin", "Adminov", OLD_PHONE, "adminov@greenmail.io",
                LocalDate.of(2001, Month.JANUARY, 1), "superadmin", true);
        admin.addRole(Role.ADMIN);
        admin = accountJPA.saveAndFlush(admin);
        entityManager.clear();
    }

    @Test
    void checkPhonePresence() {
        assertThat(accountJPA.getPhone(OLD_PHONE)).contains(OLD_PHONE);
        assertThat(accountJPA.getPhone(NEW_PHONE)).isEmpty();
    }

    @Test
    void searchByPhone() {
        assertThat(accountJPA.findByPhone(OLD_PHONE)).contains(admin);
        assertThat(accountJPA.getWithBills(OLD_PHONE)).contains(admin);
    }

    @Test
    void updateDetachedAccount_persistsChangesAndSetsUpdatedAt() {
        Account detached = accountJPA.findByPhone(OLD_PHONE).orElseThrow(AssertionError::new);
        entityManager.clear();

        detached.setPhone(NEW_PHONE);
        detached.setActive(false);
        accountJPA.saveAndFlush(detached);
        entityManager.clear();

        Account reloaded = accountJPA.findByPhone(NEW_PHONE).orElseThrow(AssertionError::new);
        assertThat(reloaded.isActive()).isFalse();
        assertThat(reloaded.getUpdatedAt()).isNotNull();
    }

    @Test
    void getAll_returnsOnlyClientsOrderedById() {
        Account first = accountJPA.save(client("Kae", "Yukawa", "1111111111", "yukawa@greenmail.io", true));
        Account second = accountJPA.save(client("Hannah", "Waddingham", "2222222222", "waddingham@greenmail.io", true));
        Account anotherAdmin = new Account("Ella", "Hughes", "3333333333", "hughes@greenmail.io",
                LocalDate.of(1995, Month.JUNE, 13), "pass3", true);
        anotherAdmin.addRole(Role.ADMIN);
        accountJPA.save(anotherAdmin);
        flushAndClear();

        List<Account> clients = accountJPA.getAll();
        List<Integer> ids = clients.stream()
                .map(Account::getId)
                .collect(Collectors.toList());
        assertThat(ids).containsExactly(first.getId(), second.getId());
    }

    @Test
    void duplicatePhone_throwsDataIntegrityViolationException() {
        Account duplicate = client("Dup", "User", OLD_PHONE, "dup@greenmail.io", true);

        assertThatExceptionOfType(DataIntegrityViolationException.class)
                .isThrownBy(() -> accountJPA.saveAndFlush(duplicate));
    }

    @Test
    void unlockDetachedAccounts_activatesAndUpdatesTimestamp() {
        List<Account> disabled = Arrays.asList(
                client("Kylie", "Bunbury", "4444444444", "bunbury@greenmail.io", false),
                client("Kae", "Yukawa", "1111111111", "yukawa@greenmail.io", false),
                client("Hannah", "Waddingham", "2222222222", "waddingham@greenmail.io", false),
                client("Ella", "Hughes", "3333333333", "hughes@greenmail.io", false)
        );
        accountJPA.saveAll(disabled);
        flushAndClear();

        entityManager.getEntityManager().createNativeQuery(
                "UPDATE {h-schema}accounts SET updated_at = :ts WHERE is_active = false")
                .setParameter("ts", OffsetDateTime.now().minusMinutes(5L))
                .executeUpdate();
        flushAndClear();

        OffsetDateTime threshold = OffsetDateTime.now().minusMinutes(1L);
        List<Account> locked = accountJPA.findByIsActiveAndUpdatedAtIsBefore(false, threshold);
        assertThat(locked).hasSize(4);

        entityManager.clear();

        locked.forEach(acc -> acc.setActive(true));
        accountJPA.saveAll(locked);
        flushAndClear();

        assertThat(accountJPA.findByIsActiveAndUpdatedAtIsBefore(false, threshold)).isEmpty();
        assertThat(accountJPA.getAll())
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
