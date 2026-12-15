package com.github.irybov.bankdemomvc.jpa;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;

import javax.persistence.LockModeType;
import javax.persistence.QueryHint;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;

import com.github.irybov.bankdemomvc.entity.Account;

public interface AccountJPA extends JpaRepository<Account, Integer> {
	
	Optional<Account> findByPhone(String phone);
	
	@QueryHints({@QueryHint(name = "javax.persistence.lock.timeout", value = "3000")})
	@Lock(LockModeType.PESSIMISTIC_WRITE)
	@Query("SELECT a FROM Account a WHERE a.id = :id")
	Optional<Account> findByIdForUpdate(@Param("id") int id);
	
	@Query("SELECT phone FROM Account WHERE phone=:check")
	Optional<String> getPhone(String check);
	
	@Query("SELECT DISTINCT a FROM Account a JOIN a.roles r WHERE r = 'CLIENT' ORDER BY a.id ASC")
	List<Account> getAll();
	
	@Query("SELECT a FROM Account a LEFT JOIN FETCH a.bills WHERE a.phone=:phone")
	Optional<Account> getWithBills(String phone);
	
	List<Account> findByIsActiveAndUpdatedAtIsBefore(boolean isActive, OffsetDateTime updatedAt);
	
	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("UPDATE Account a SET a.isActive = true, a.updatedAt = :updatedAt WHERE a.id IN :ids")
	void batchUnlock(@Param("ids") List<Integer> ids, @Param("updatedAt") OffsetDateTime updatedAt);
	
}
