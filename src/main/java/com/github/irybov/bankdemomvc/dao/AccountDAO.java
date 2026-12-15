package com.github.irybov.bankdemomvc.dao;

import java.sql.Statement;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;

import javax.persistence.EntityManager;
import javax.persistence.LockModeType;
import javax.persistence.PersistenceContext;

import org.hibernate.Hibernate;
import org.hibernate.Session;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Repository;

import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.security.Role;

@Repository
public class AccountDAO {

	@PersistenceContext
	private EntityManager entityManager;

	public void saveAccount(Account account) {
		entityManager.persist(account);
//		entityManager.flush();
	}
	
	public void updateAccount(Account account) {
	    if (account.getId() == null) entityManager.persist(account);
	    else entityManager.merge(account);
	}
/*	
	public void deleteAccount(Account account) {
//		entityManager.remove(account);
		entityManager.remove(entityManager.contains(account) ? account : entityManager.merge(account));
	}
*/
	public Account getAccount(String phone) {
		return entityManager.createQuery("SELECT a FROM Account a WHERE a.phone=:phone",
				Account.class)
				.setParameter("phone", phone)
				.getResultStream().findFirst().orElse(null);
//				.getSingleResult();
	}
		
	public Account getAccountForUpdate(int id) {
		setLockTimeout(3000);
	    return entityManager.find(Account.class, id, LockModeType.PESSIMISTIC_WRITE);
	}
	
	private void setLockTimeout(int timeoutMs) {
		Session session = entityManager.unwrap(Session.class);
		session.doWork(connection -> {
			String dbProduct = connection.getMetaData().getDatabaseProductName();
			try (Statement stmt = connection.createStatement()) {
				if ("PostgreSQL".equalsIgnoreCase(dbProduct)) {
					stmt.execute("SET LOCAL lock_timeout = '" + timeoutMs + "ms'");
				}
				else if ("H2".equalsIgnoreCase(dbProduct)) {
					stmt.execute("SET LOCK_TIMEOUT " + timeoutMs);
				}
			}
		});
	}
		
	public Account getById(int id) {
		return entityManager.find(Account.class, id);
	}
	
	public Optional<String> getPhone(String check) {
		return entityManager.createQuery("SELECT phone FROM Account WHERE phone=:check",
				String.class)
				.setParameter("check", check)
				.getResultStream().findFirst();
//				.getSingleResult();
	}
	
	public List<Account> getAll() {
		return entityManager.createQuery
				("SELECT DISTINCT a FROM Account a JOIN a.roles r WHERE r=:role ORDER BY a.id ASC",
				Account.class)
				.setParameter("role", Role.CLIENT)
				.getResultList();
	}
	
	public Account getWithBills(String phone) {
		return entityManager.createQuery("SELECT a FROM Account a LEFT JOIN FETCH a.bills WHERE a.phone=:phone",
				Account.class)
				.setParameter("phone", phone)
				.getResultStream().findFirst().orElse(null);
//				.getSingleResult();
	}
	
	public Account getWithRoles(String phone) {
		Account account = entityManager.createQuery("SELECT a FROM Account a WHERE a.phone=:phone",
				Account.class)
				.setParameter("phone", phone)
				.getResultStream().findFirst().orElse(null);
//				.getSingleResult();
		if(account != null) Hibernate.initialize(account.getRoles());		
		return account;
	}
	
	public List<Account> getByTime(boolean isActive, OffsetDateTime updatedAt) {		
		return entityManager.createQuery
				("SELECT a FROM Account a WHERE a.isActive=:isActive AND a.updatedAt<:updatedAt", 
				Account.class)
				.setParameter("isActive", isActive)
				.setParameter("updatedAt", updatedAt)
				.getResultList();
	}
	
	public void batchUpdate(List<Account> accounts, List<Integer> ids) {
	    if (accounts.isEmpty()) return;
	    entityManager.createQuery("UPDATE Account a SET a.isActive = true, a.updatedAt = :updatedAt WHERE a.id IN :ids")
	            .setParameter("updatedAt", OffsetDateTime.now())
	            .setParameter("ids", ids)
	            .executeUpdate();
	}
	
}
