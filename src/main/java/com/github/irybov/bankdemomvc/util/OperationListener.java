package com.github.irybov.bankdemomvc.util;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import com.github.irybov.bankdemomvc.service.OperationService;

@Component
public class OperationListener {
	
	@Autowired
	@Qualifier("operationServiceAlias")
	private OperationService operationService;
	
	@TransactionalEventListener(phase = TransactionPhase.BEFORE_COMMIT)
	public void handle(OperationEvent event) {
		operationService.save(event.getOperation());
	}
/*
	@TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
	public void onCommitted(OperationEvent event) {
	    executorService.execute(() -> {
	        try {
	            Operation op = event.getOperation();
	            String payload = mapper.writeValueAsString(new EmitterPayload(op.getRecipient(), op.getAmount()));
	            registry.send(event.getPhone(), "external-transfer", payload);
	        }
	        catch (Exception exc) {log.warn(exc.getMessage(), exc);}
	    });
	}
*/
}
