package com.github.irybov.bankdemomvc.security;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.LocalDate;
import java.util.Optional;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.util.ReflectionTestUtils;

import com.github.irybov.bankdemomvc.dao.AccountDAO;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.jpa.AccountJPA;
import com.github.irybov.bankdemomvc.misc.ImplMode;
import com.github.irybov.bankdemomvc.security.AccountDetailsService;
import com.github.irybov.bankdemomvc.security.Role;
import com.github.irybov.bankdemomvc.service.AccountService;
import com.github.irybov.bankdemomvc.service.AccountServiceDAO;
import com.github.irybov.bankdemomvc.service.AccountServiceJPA;
import com.github.irybov.bankdemomvc.util.ActiveImpl;

@ExtendWith(MockitoExtension.class)
class AccountDetailsServiceTest {

	@Mock
	private AccountJPA accountJPA;
	@Mock
	private AccountDAO accountDAO;

	private ActiveImpl activeImpl;
	private AccountDetailsService accountDetailsService;
	private Account adminEntity;

	@BeforeEach
	void set_up() {
		activeImpl = new ActiveImpl(ImplMode.JPA);
		accountDetailsService = new AccountDetailsService();
		ReflectionTestUtils.setField(accountDetailsService, "activeImpl", activeImpl);
		ReflectionTestUtils.setField(accountDetailsService, "jpa", accountJPA);
		ReflectionTestUtils.setField(accountDetailsService, "dao", accountDAO);

		adminEntity = new Account("Admin", "Adminov", "0000000000", "adminov@greenmail.io",
				LocalDate.of(2001, 1, 1), BCrypt.hashpw("superadmin", BCrypt.gensalt(4)), true);
		adminEntity.addRole(Role.ADMIN);
	}

	@ParameterizedTest
	@EnumSource(ImplMode.class)
	void can_load_user(ImplMode mode) {
		String phone = "0000000000";
		activeImpl.set(mode);

		if (mode == ImplMode.JPA) {
			when(accountJPA.findByPhone(phone)).thenReturn(Optional.of(adminEntity));
		} else {
			when(accountDAO.getWithRoles(phone)).thenReturn(adminEntity);
		}

		UserDetails details = accountDetailsService.loadUserByUsername(phone);
		assertThat(details.getAuthorities().isEmpty()).isFalse();
		assertThat(details.isEnabled()).isTrue();
		assertThat(BCrypt.checkpw("superadmin", details.getPassword())).isTrue();
		assertThat(details.getUsername()).isEqualTo(phone);

		if (mode == ImplMode.JPA) {
			verify(accountJPA).findByPhone(phone);
			verifyNoInteractions(accountDAO);
		} else {
			verify(accountDAO).getWithRoles(phone);
			verifyNoInteractions(accountJPA);
		}
	}

	@ParameterizedTest
	@EnumSource(ImplMode.class)
	void no_user_found(ImplMode mode) {
		String phone = "9999999999";
		activeImpl.set(mode);

		if (mode == ImplMode.JPA) {
			when(accountJPA.findByPhone(phone)).thenReturn(Optional.empty());
		}
		else {
			when(accountDAO.getWithRoles(phone)).thenReturn(null);
		}

		assertThatThrownBy(() -> accountDetailsService.loadUserByUsername(phone))
			.isInstanceOf(UsernameNotFoundException.class)
			.hasMessage("User " + phone + " not found");

		if (mode == ImplMode.JPA) {
			verify(accountJPA).findByPhone(phone);
			verifyNoInteractions(accountDAO);
		}
		else {
			verify(accountDAO).getWithRoles(phone);
			verifyNoInteractions(accountJPA);
		}
	}
}
