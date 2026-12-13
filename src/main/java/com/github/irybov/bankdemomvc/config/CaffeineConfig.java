package com.github.irybov.bankdemomvc.config;

import java.util.concurrent.TimeUnit;

import org.springframework.cache.annotation.EnableCaching;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.irybov.bankdemomvc.controller.dto.AccountRequest;

@EnableCaching
@Configuration
public class CaffeineConfig {
	
	@Bean
	public Cache<String, String> otpCache() {
		return Caffeine.newBuilder().expireAfterWrite(1, TimeUnit.MINUTES).build();
	}
	
	@Bean
	public Cache<String, AccountRequest> pendingAccountsCache() {
	    return Caffeine.newBuilder()
	        .expireAfterWrite(5, TimeUnit.MINUTES)
	        .maximumSize(1_000)
	        .build();
	}
}
