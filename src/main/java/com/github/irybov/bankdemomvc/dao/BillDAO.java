package com.github.irybov.bankdemomvc.dao;

import java.sql.Statement;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import javax.persistence.EntityManager;
import javax.persistence.LockModeType;
import javax.persistence.PersistenceContext;

import org.hibernate.Session;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Repository;

import com.github.irybov.bankdemomvc.entity.Bill;

@Repository
public class BillDAO {

	@PersistenceContext
	private EntityManager entityManager;
	
	public void saveBill(Bill bill) {		
		entityManager.persist(bill);
	}
	
	public void updateBill(Bill bill) {		
		if (bill.getId() == null) entityManager.persist(bill);
		else entityManager.merge(bill);
	}
	
	public void deleteBill(int id) {	
		Bill bill = getBill(id);
		if (bill != null) entityManager.remove(bill);
	}
	
	public Bill getBill(int id) {
		return entityManager.find(Bill.class, id);
	}

/*	public String getPhone(int billId) {
		return (String) entityManager.createNativeQuery
		("SELECT phone FROM {h-schema}accounts WHERE id = "
				+ "(SELECT account_id FROM {h-schema}bills WHERE id=:billId)")
				.setParameter("billId", billId)				
				.getSingleResult();
	}
	
	public String getPhone(int billId) {
		return getBill(billId).getOwner().getPhone();
	}
	
	public List<Integer> getAll(String billCurrency){
		return entityManager.createQuery("SELECT id FROM Bill WHERE currency=:billCurrency",
				Integer.class)
				.setParameter("billCurrency", billCurrency)
				.getResultList();
	}*/
	
	public List<Bill> getAll(){
		return entityManager.createQuery("SELECT b FROM Bill b", Bill.class).getResultList();
	}
	
	public List<Bill> getByOwner(int id){
		return entityManager.createQuery("SELECT b FROM Bill b WHERE b.owner.id=:id", Bill.class)
							.setParameter("id", id)
							.getResultList();
	}
	
	public Bill getBillForUpdate(int id) {
		setLockTimeout(3000);
//		Map<String, Object> properties = Collections.singletonMap("javax.persistence.lock.timeout", 3000);
//		return entityManager.find(Bill.class, id, LockModeType.PESSIMISTIC_WRITE, properties);
		return entityManager.find(Bill.class, id, LockModeType.PESSIMISTIC_WRITE);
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
	
}
