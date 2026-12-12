package com.github.irybov.bankdemomvc.jpa;

import java.util.List;
import java.util.Optional;

import javax.persistence.LockModeType;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
//import org.springframework.data.jpa.repository.Query;
//import org.springframework.data.repository.CrudRepository;
import org.springframework.data.repository.query.Param;

import com.github.irybov.bankdemomvc.entity.Bill;

public interface BillJPA extends JpaRepository<Bill, Integer> {

//	@Query("SELECT b FROM Bill b WHERE b.owner.id=:id")
//	List<Bill> getAll(int id);
	
	List<Bill> findByOwnerId(int id);
	
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT b FROM Bill b WHERE b.id = :id")
    Optional<Bill> findByIdForUpdate(@Param("id") int id);
	
}
