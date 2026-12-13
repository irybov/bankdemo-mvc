package com.github.irybov.bankdemomvc.config;

import java.util.Arrays;

import javax.servlet.http.HttpServletResponse;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.builders.WebSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
//import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
//import org.springframework.web.servlet.config.annotation.CorsRegistry;
//import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import com.github.irybov.bankdemomvc.security.CustomAuthenticationDetailsSource;

@EnableWebSecurity
//@EnableGlobalMethodSecurity(prePostEnabled = true)
public class SecurityConfig extends WebSecurityConfigurerAdapter {

	@Value("${server.address}")
	private String uri;
	@Value("${server.port}")
	private int port;
	
//	@Autowired
//	private DataSource dataSource;
//    @Autowired
//    private AuthenticationProvider authProvider;
//    @Autowired
//    private CustomAuthenticationDetailsSource authenticationDetailsSource;
	
	private final CsrfTokenRepository csrfTokenRepository = new HttpSessionCsrfTokenRepository();
	
	private final AuthenticationProvider authProvider;
	private final CustomAuthenticationDetailsSource authenticationDetailsSource;
	public SecurityConfig(AuthenticationProvider authProvider, 
			CustomAuthenticationDetailsSource authenticationDetailsSource) {
		this.authProvider = authProvider;
		this.authenticationDetailsSource = authenticationDetailsSource;
	}
	
    private static final String[] GHOST_LIST_URLS = {
    		"/home", 
    		"/register"
    };
    private static final String[] WHITE_LIST_URLS = { 
    		"/login", 
    		"/confirm", 
    		"/activate/*", 
    		"/webjars/**", 
    		"/css/**", 
    		"/js/**", 
			"/bills/external"
    };
    private static final String[] SHARED_LIST_URLS = {
    		"/bills/**", 
    		"/accounts/show", 
    		"/accounts/password"
    };
    private static final String[] ADMINS_LIST_URLS = {
    		"/configuration/**", 
			"/swagger*/**", 
			"/**/api-docs/**", 
			"/control", 
    		"/accounts/search/*", 
    		"/accounts/status/{id}", 
    		"/accounts/list/*", 
			"/operations/**", 
			"/h2-console/**"
    };
	
/*    private final AccountDetailsService accountDetailsService;
    public SecurityConfig(AccountDetailsService accountDetailsService) {
        this.accountDetailsService = accountDetailsService;
    }	
	@Bean
	protected BCryptPasswordEncoder passwordEncoder() {
	    return new BCryptPasswordEncoder(4);
	}*/    
    @Override
    protected void configure(AuthenticationManagerBuilder auth) throws Exception {
/*
		auth.inMemoryAuthentication()
			.withUser("remote")
			.password(passwordEncoder.encode("remote"))
			.roles("REMOTE");
*/
    	auth.authenticationProvider(authProvider);
/*    	
        DaoAuthenticationProvider dao = new DaoAuthenticationProvider();
        dao.setUserDetailsService(userDetailsService);
        dao.setPasswordEncoder(passwordEncoder);
        auth.authenticationProvider(dao);
*/    	
//        auth.userDetailsService(accountDetailsService)
//            .passwordEncoder(passwordEncoder());
    }
	
/*	@Override
	protected void configure(AuthenticationManagerBuilder auth) throws Exception {
		
		auth.jdbcAuthentication().dataSource(dataSource)
			.usersByUsernameQuery("SELECT phone, password, is_active::int "
								+ "FROM bankdemo.accounts WHERE phone=?")
		    .authoritiesByUsernameQuery
		    ("SELECT phone, roles FROM bankdemo.accounts AS a INNER JOIN bankdemo.roles AS r "
		    + "ON a.id=r.account_id WHERE a.phone=?")
		    .passwordEncoder(passwordEncoder())
		    .rolePrefix("ROLE_");
	}*/
	
	@Override
	protected void configure(HttpSecurity http) throws Exception {

		http
			.sessionManagement()
			.invalidSessionUrl("/login?invalid-session=true")
	        .maximumSessions(1)
	        .expiredUrl("/login?invalid-session=true")
	        .maxSessionsPreventsLogin(true)
	        	.and()
	        	.and()
			.authorizeRequests()
			.mvcMatchers(WHITE_LIST_URLS).permitAll()
			.mvcMatchers(GHOST_LIST_URLS).anonymous()
			.mvcMatchers(SHARED_LIST_URLS).hasAnyRole("ADMIN", "CLIENT")
			.mvcMatchers(ADMINS_LIST_URLS).hasRole("ADMIN")
			.anyRequest().authenticated()
				.and()
		    .csrf()
		    .csrfTokenRepository(csrfTokenRepository)
		    .sessionAuthenticationStrategy(new CsrfAuthenticationStrategy(csrfTokenRepository))
		    .ignoringAntMatchers("/bills/external")
		        .and()
			.formLogin()
			.authenticationDetailsSource(authenticationDetailsSource)
			.usernameParameter("phone")
			.loginPage("/home")
			.loginProcessingUrl("/auth")
			.defaultSuccessUrl("/success", true)
            .failureUrl("/login?error=true")
				.and()
			.logout()
            .logoutRequestMatcher(new AntPathRequestMatcher("/logout", "POST"))
            .invalidateHttpSession(true)
            .clearAuthentication(true)
            .deleteCookies("JSESSIONID")
			.logoutSuccessUrl("/home?logout=true")
				.and()
			.httpBasic().disable();
	}
	
    @Override
    public void configure(WebSecurity web) throws Exception {web.ignoring().mvcMatchers("/error");}
    
    @Configuration
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public class OTPSecurityConfig extends WebSecurityConfigurerAdapter {
   	
    	@Override
        protected void configure(HttpSecurity http) throws Exception {
    		
    	    http
            .mvcMatcher("/code")
            .csrf().disable()
            .sessionManagement()
                .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                .and()
            .httpBasic()
                .authenticationEntryPoint((request, response, authException) -> {
                    response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                    response.setContentType("text/plain;charset=UTF-8");
                    response.getWriter().write(authException.getMessage());
                })
                .and()
            .authorizeRequests()
                .mvcMatchers("/code").hasRole("TEMP");
        }
    	
    }
    
    @Configuration
    @Order(Ordered.HIGHEST_PRECEDENCE+1)
    public static class RemoteSecurityConfig extends WebSecurityConfigurerAdapter {
    	
        @Override
        protected void configure(AuthenticationManagerBuilder auth) throws Exception {
        	
    		auth.inMemoryAuthentication()
    			.withUser("remote")
    			.password(BCrypt.hashpw("remote", BCrypt.gensalt(4)))
    			.roles("REMOTE")
    				.and()
        		.withUser("admin")
        		.password(BCrypt.hashpw("admin", BCrypt.gensalt(4)))
        		.roles("ADMIN");
        }
    	
    	@Override
        protected void configure(HttpSecurity http) throws Exception {
    		
            http
            	.csrf()
    		    .disable()
                .antMatcher("/actuator/**")
                .authorizeRequests()
                .antMatchers("/actuator/**").hasRole("REMOTE")
        			.and()
                .httpBasic();
        }
    	
    }
	
//    @Bean
    CorsConfigurationSource corsConfigurationSource() {

		UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
		CorsConfiguration configuration = new CorsConfiguration();
		configuration.setAllowedOrigins(Arrays.asList("http://" + uri + ":" + port));
//		configuration.setAllowedOriginPatterns(Arrays.asList("http://" + uri +":" + port));
		configuration.setAllowedMethods(Arrays.asList("*"));
		configuration.setAllowCredentials(true);
		configuration.setExposedHeaders(Arrays.asList("*"));
//		configuration.setMaxAge(1800L);
		configuration.setAllowedHeaders(Arrays.asList("*"));
		source.registerCorsConfiguration("/**", configuration);
		return source;
    }
    
}
