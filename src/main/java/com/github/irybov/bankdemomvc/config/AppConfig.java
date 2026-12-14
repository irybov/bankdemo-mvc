package com.github.irybov.bankdemomvc.config;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.concurrent.Executor;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.jdbc.DataSourceBuilder;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.context.annotation.PropertySource;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.security.task.DelegatingSecurityContextAsyncTaskExecutor;
import org.springframework.security.web.session.HttpSessionEventPublisher;
import org.springframework.web.client.DefaultResponseErrorHandler;
import org.springframework.web.client.RestTemplate;

import com.github.irybov.bankdemomvc.service.AccountService;
import com.github.irybov.bankdemomvc.service.BillService;
import com.github.irybov.bankdemomvc.service.OperationService;
import com.github.irybov.bankdemomvc.util.ActiveImpl;
import com.github.irybov.bankdemomvc.validation.AccountValidator;

@PropertySource("classpath:custom.properties")
@EnableScheduling
@Configuration
@ComponentScan(basePackages="com.github.irybov.bankdemomvc.config")
@EnableJpaRepositories(enableDefaultTransactions = false, basePackages="com.github.irybov.bankdemomvc")
public class AppConfig {

    @Autowired
    private ApplicationContext context;
	
/*	@ConfigurationProperties(prefix = "spring.datasource")
	@Bean
	@Primary
	public DataSource datasource() {
		return DataSourceBuilder.create().build();
	}*/
	
    @Bean
    public AccountService accountServiceAlias(ActiveImpl mode) {
        return routingProxy(AccountService.class, "accountService", mode);
    }

    @Bean
    public BillService billServiceAlias(ActiveImpl mode) {
        return routingProxy(BillService.class, "billService", mode);
    }

    @Bean
    public OperationService operationServiceAlias(ActiveImpl mode) {
        return routingProxy(OperationService.class, "operationService", mode);
    }

    @SuppressWarnings("unchecked")
    private <T> T routingProxy(Class<T> type, String prefix, ActiveImpl mode) {
        return (T) Proxy.newProxyInstance(
            type.getClassLoader(),
            new Class<?>[] { type },
            (proxy, method, args) -> {
                if (method.getDeclaringClass() == Object.class) {
                    String name = method.getName();
                    if ("toString".equals(name)) return prefix + "Proxy[" + mode.get() + "]";
                    if ("hashCode".equals(name)) return System.identityHashCode(proxy);
                    if ("equals".equals(name)) return args != null && args.length == 1 && proxy == args[0];
                    return method.invoke(this, args);
                }
                Object target = context.getBean(prefix + mode.get().name());
                try {return method.invoke(target, args);}
                catch (InvocationTargetException ex) {throw ex.getTargetException();}
            }
        );
    }    
    
    @Bean
    @Primary
    public AccountValidator beforeCreateAccountValidator() {
        return new AccountValidator();
    }
    
    @Bean(destroyMethod = "shutdown")
    public ThreadPoolTaskExecutor webTaskExecutor() {
        final int cores = Runtime.getRuntime().availableProcessors();
        final ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(cores);
        executor.setMaxPoolSize(cores * 5);
        executor.setQueueCapacity(cores * 10);
        executor.setThreadNamePrefix("web-async-");
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(10);
        executor.initialize();
        return executor;
    }

    @Bean
    @Primary
    public Executor asyncExecutor(ThreadPoolTaskExecutor webTaskExecutor) {
        return new DelegatingSecurityContextAsyncTaskExecutor(webTaskExecutor);
    }

    @Bean(name = "schedulerTaskExecutor", destroyMethod = "shutdown")
    public Executor schedulerTaskExecutor() {
        final ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(2);
        executor.setQueueCapacity(5);
        executor.setThreadNamePrefix("job-unlock-");
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(15);
        executor.initialize();
        return executor;
    }
    
    @Bean
    public RestTemplate restTemplate() {
        return new RestTemplateBuilder()
        		.errorHandler(new DefaultResponseErrorHandler() {
                    @Override
                    public void handleError(ClientHttpResponse response) throws IOException {
                        //do nothing :)
                    }
                })
                .build();
    }
    
    @Bean
    public HttpSessionEventPublisher httpSessionEventPublisher() {
    	return new HttpSessionEventPublisher();
    }
}
