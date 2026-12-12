package com.github.irybov.bankdemomvc.controller;

import javax.servlet.http.HttpServletResponse;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.support.DefaultSingletonBeanRegistry;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.github.irybov.bankdemomvc.misc.ImplMode;
import com.github.irybov.bankdemomvc.security.AccountDetailsService;
import com.github.irybov.bankdemomvc.security.LoginListener;
import com.github.irybov.bankdemomvc.security.UnlockService;
import com.github.irybov.bankdemomvc.service.AccountService;
import com.github.irybov.bankdemomvc.service.BillService;
import com.github.irybov.bankdemomvc.service.OperationService;
import com.github.irybov.bankdemomvc.util.ActiveImpl;

import io.swagger.annotations.Api;
import io.swagger.annotations.ApiOperation;
import lombok.extern.slf4j.Slf4j;

@Api(description = "Special controller for runtime switch of model's layer type")
@Slf4j
@RestController
public class MegaController extends BaseController {
	
	@Autowired
	private ActiveImpl activeImpl;
	
	@ApiOperation("Switchs model's layer type wired to defined controllers")
	@PreAuthorize("hasRole('ADMIN')")
	@PutMapping("/control")
	public String changeServiceImpl(@RequestParam String impl, HttpServletResponse response) {

	    ImplMode target;
	    try {
	        target = ImplMode.valueOf(impl);
	    }
	    catch (IllegalArgumentException ex) {
	        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
	        log.warn("Admin {} tried to switch services implementation to {}",
	                authentication().getName(), impl);
	        return String.format("Wrong implementation type %s specified, retry", impl);
	    }

	    activeImpl.set(target);
	    log.info("Admin {} has switched services implementation to {}",
	            authentication().getName(), target);
	    return "Services implementation has been switched to " + target;
	}
	
	@PreAuthorize("hasRole('ADMIN')")
	@GetMapping("/csrf")
    public CsrfToken getToken(CsrfToken token) {
        return token;
    }
	
}
