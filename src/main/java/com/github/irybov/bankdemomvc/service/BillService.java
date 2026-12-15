package com.github.irybov.bankdemomvc.service;

import java.util.List;

import javax.persistence.EntityNotFoundException;

import com.github.irybov.bankdemomvc.controller.dto.BillResponse;
import com.github.irybov.bankdemomvc.entity.Bill;
import com.github.irybov.bankdemomvc.entity.Operation;
import com.github.irybov.bankdemomvc.exception.PaymentException;

public interface BillService {

	void saveBill(Bill bill);
	
	void deleteBill(int id);
	
	void deposit(Operation operation) ;
	
	void withdraw(Operation operation);
	
	void transfer(Operation operation);
	
	void external(Operation operation);
	
	void outward(Operation operation) ;
	
	boolean changeStatus(int id);
	
	BillResponse getBillDTO(int id);
	
	List<BillResponse> getAll(int id);
	
    default void lockForUpdate(int id) {
        throw new UnsupportedOperationException("Not implemented");
    }
}
