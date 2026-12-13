package com.github.irybov.bankdemomvc.security;

import java.util.Arrays;
import java.util.Collections;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.github.benmanes.caffeine.cache.Cache;

public class CustomAuthenticationProvider implements AuthenticationProvider {
	
	@Autowired
	private AccountDetailsService accountDetailsService;
	@Autowired
	private PasswordEncoder passwordEncoder;
	@Autowired
	@Qualifier("otpCache")
	private Cache<String, String> cache;

	@Override
	public Authentication authenticate(Authentication auth) throws AuthenticationException {
		
        final String password = auth.getCredentials().toString();
        final AccountDetails details = accountDetailsService.loadUserByUsername(auth.getName());

        if (!passwordEncoder.matches(password, details.getPassword())) {
            throw new BadCredentialsException("Wrong password");
        }

        if (auth.getDetails() instanceof CustomWebAuthenticationDetails) {
            String rawCode = ((CustomWebAuthenticationDetails) auth.getDetails()).getCode();
            if (rawCode == null || rawCode.trim().isEmpty()) {
                throw new BadCredentialsException("Absent verification code");
            }

            String code = rawCode.trim();
            String email = details.getAccount().getEmail();
            String cachedCode = cache.getIfPresent(email);

            if (cachedCode == null || !cachedCode.equals(code)) {
                throw new BadCredentialsException("Invalid verification code");
            }

            cache.invalidate(email);
            return new UsernamePasswordAuthenticationToken(details, password, details.getAuthorities());
        }
        else {
            return new UsernamePasswordAuthenticationToken(
                    details,
                    password,
                    Collections.singletonList(new SimpleGrantedAuthority("ROLE_TEMP"))
            );
        }
	}

	@Override
	public boolean supports(Class<?> authentication) {
		return authentication.equals(UsernamePasswordAuthenticationToken.class);
	}

}
