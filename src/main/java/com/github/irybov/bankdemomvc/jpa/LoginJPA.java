package com.github.irybov.bankdemomvc.jpa;

import java.time.OffsetDateTime;
import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import com.github.irybov.bankdemomvc.entity.Login;
import com.github.irybov.bankdemomvc.entity.LoginFailure;

public interface LoginJPA extends JpaRepository<Login, Long> {
	
	@Query("SELECT l FROM LoginFailure l WHERE l.account.id = :id AND l.createdAt > :createdAt")
	List<LoginFailure> findRecentFailures(@Param("id") int id, @Param("createdAt") OffsetDateTime createdAt);
}
