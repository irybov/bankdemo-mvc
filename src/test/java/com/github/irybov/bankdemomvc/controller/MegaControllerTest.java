package com.github.irybov.bankdemomvc.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.CoreMatchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import com.github.irybov.bankdemomvc.config.SecurityBeans;
import com.github.irybov.bankdemomvc.config.SecurityConfig;
import com.github.irybov.bankdemomvc.misc.ImplMode;
import com.github.irybov.bankdemomvc.util.ActiveImpl;

@Disabled
@WebMvcTest(MegaController.class)
@WithMockUser(username = "0000000000", roles = "ADMIN")
@Import({SecurityBeans.class, SecurityConfig.class, ActiveImpl.class})
class MegaControllerTest {

	@Autowired
	private MockMvc mockMVC;

	@Autowired
	private ActiveImpl activeImpl;

	@Value("${bean.service-impl}")
	private ImplMode initialImpl;

	@Test
	void can_change_implementation() throws Exception {
		ImplMode other = initialImpl == ImplMode.JPA ? ImplMode.DAO : ImplMode.JPA;

		mockMVC.perform(put("/control").with(csrf()).param("impl", other.name()))
				.andExpect(status().isOk())
				.andExpect(content()
					.string(containsString("Services implementation has been switched to " + other)));
		assertThat(activeImpl.get()).isEqualTo(other);

		mockMVC.perform(put("/control").with(csrf()).param("impl", initialImpl.name()))
				.andExpect(status().isOk())
				.andExpect(content()
					.string(containsString("Services implementation has been switched to " + initialImpl)));
		assertThat(activeImpl.get()).isEqualTo(initialImpl);
	}

	@Test
	void wrong_implementation_type() throws Exception {
		String impl = "XXX";
		mockMVC.perform(put("/control").with(csrf()).param("impl", impl))
				.andExpect(status().isBadRequest())
				.andExpect(content()
					.string(containsString("Wrong implementation type " + impl + " specified, retry")));
		assertThat(activeImpl.get()).isEqualTo(initialImpl);
	}

	@WithMockUser(username = "1111111111", roles = "CLIENT")
	@Test
	void credentials_forbidden() throws Exception {
		ImplMode other = initialImpl == ImplMode.JPA ? ImplMode.DAO : ImplMode.JPA;

		mockMVC.perform(put("/control").with(csrf()).param("impl", other.name()))
				.andExpect(status().isForbidden());
		assertThat(activeImpl.get()).isEqualTo(initialImpl);
	}
	
	@AfterEach
	void resetImplMode() {activeImpl.set(initialImpl);}
	
}
