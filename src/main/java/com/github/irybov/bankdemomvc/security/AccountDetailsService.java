package com.github.irybov.bankdemomvc.security;

import java.util.Optional;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.core.AuthenticationException;
//import org.springframework.context.ApplicationContext;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.github.irybov.bankdemomvc.dao.AccountDAO;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.jpa.AccountJPA;
import com.github.irybov.bankdemomvc.misc.ImplMode;
import com.github.irybov.bankdemomvc.service.AccountService;
import com.github.irybov.bankdemomvc.service.AccountServiceDAO;
import com.github.irybov.bankdemomvc.service.AccountServiceJPA;
import com.github.irybov.bankdemomvc.util.ActiveImpl;

@Service
public class AccountDetailsService implements UserDetailsService {
	
	@Autowired
	private AccountJPA jpa;
	@Autowired
	private AccountDAO dao;

	@Autowired
	public ActiveImpl activeImpl;
		
	@Transactional(readOnly = true)
	@Override
	public AccountDetails loadUserByUsername(String phone) throws AuthenticationException {
		
	    ImplMode mode = activeImpl.get();
	    Account account;
	    switch (mode) {
	        case JPA:
	            account = jpa.findByPhone(phone)
	                    .orElseThrow(() -> new UsernameNotFoundException("User " + phone + " not found"));
	            break;
	        case DAO:
	            account = dao.getWithRoles(phone);
	            if (account == null) throw new UsernameNotFoundException("User " + phone + " not found");
	            break;
	        default:
	            throw new IllegalStateException("Unsupported impl mode: " + mode);
	    }
	    if (!account.isActive()) throw new DisabledException("User is disabled");
	    return new AccountDetails(account);
	}
	
}
