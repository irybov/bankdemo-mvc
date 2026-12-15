package com.github.irybov.bankdemomvc.service;

import java.util.List;
import java.util.Optional;

import javax.persistence.EntityNotFoundException;
import javax.persistence.PersistenceException;

import com.github.irybov.bankdemomvc.controller.dto.AccountRequest;
import com.github.irybov.bankdemomvc.controller.dto.AccountResponse;
import com.github.irybov.bankdemomvc.controller.dto.BillResponse;

public interface AccountService {

    void saveAccount(AccountRequest accountRequest);

    AccountResponse getAccountDTO(String phone);

    boolean verifyAccount(String phone, String current);

    BillResponse addBill(String phone, String currency);

    void changePassword(String phone, String password);

    boolean comparePassword(String oldPassword, String phone);

    Boolean changeStatus(int id);

    Optional<String> getPhone(String phone);

    List<AccountResponse> getAll();

    AccountResponse getFullDTO(String phone);
    
    default void lockForUpdate(int id) {
        throw new UnsupportedOperationException("lockForUpdate is not implemented");
    }
}
