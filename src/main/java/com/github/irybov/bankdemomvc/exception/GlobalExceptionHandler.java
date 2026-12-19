package com.github.irybov.bankdemomvc.exception;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.validation.ConstraintViolation;
import javax.validation.ConstraintViolationException;

import org.springframework.dao.PessimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.TransactionSystemException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.ModelAndView;

import com.github.irybov.bankdemomvc.controller.AdminController;
import com.github.irybov.bankdemomvc.controller.AuthController;
import com.github.irybov.bankdemomvc.controller.BankController;
import com.github.irybov.bankdemomvc.validation.ValidationErrorResponse;
import com.github.irybov.bankdemomvc.validation.Violation;

import lombok.extern.slf4j.Slf4j;

@Slf4j
@ControllerAdvice(assignableTypes = {BankController.class, AuthController.class, AdminController.class})
public class GlobalExceptionHandler {

    @ExceptionHandler(ConstraintViolationException.class)
    ModelAndView handleConstraintValidation(ConstraintViolationException exc) {
    	
        log.warn("Constraint violation: {}", exc.getMessage());
        List<Violation> violations = exc.getConstraintViolations().stream()
                .map(v -> new Violation(v.getMessage()))
                .collect(Collectors.toList());

        ModelAndView mav = new ModelAndView("error");
        mav.addObject("violations", violations);
        mav.setStatus(HttpStatus.BAD_REQUEST);
        return mav;
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    @ResponseBody
    ResponseEntity<List<String>> handleMethodArgumentNotValid(MethodArgumentNotValidException exc) {
    	
        List<String> errors = exc.getBindingResult().getFieldErrors().stream()
                .map(FieldError::getDefaultMessage)
                .collect(Collectors.toList());
        log.warn("Validation failed: {}", errors);
        return ResponseEntity.badRequest().body(errors);
    }

    @ExceptionHandler(PaymentException.class)
    ModelAndView handlePaymentException(HttpServletRequest request, PaymentException exc) {
    	
        log.error("Payment processing error: {}", exc.getMessage(), exc);
        String action = request.getParameter("action");
        String viewName;
        if ("transfer".equals(action)) {
            viewName = "bill/transfer";
        }
        else if ("external".equals(action)) {
            viewName = "bill/external";
        } 
        else {
            viewName = "bill/payment";
        }

        ModelAndView mav = new ModelAndView(viewName);
        Map<?, ?> pathVariables = (Map<?, ?>) request.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE);
        if (pathVariables != null && pathVariables.get("id") != null) {
            mav.addObject("id", Integer.parseInt(pathVariables.get("id").toString()));
        }

        mav.addObject("action", action);
        mav.addObject("balance", request.getParameter("balance"));
        mav.addObject("message", exc.getMessage());
        mav.setStatus(HttpStatus.BAD_REQUEST);
        return mav;
    }
    
    @ExceptionHandler({PessimisticLockingFailureException.class, TransactionSystemException.class})
    @ResponseBody
    public ResponseEntity<String> handleLockException(RuntimeException ex) {
        if (isLockTimeoutOrConcurrencyError(ex)) {
            return ResponseEntity
                    .status(HttpStatus.CONFLICT)
                    .header("Retry-After", "1")
                    .body("Resource is currently locked by another operation. Please retry.");
        }
        throw ex;
    }

    private boolean isLockTimeoutOrConcurrencyError(Throwable ex) {
        if (ex instanceof PessimisticLockingFailureException) {
            return true;
        }
        Throwable current = ex;
        while (current != null) {
            String msg = current.getMessage();
            if (msg != null && (msg.contains("Concurrent update in table")
                    || msg.contains("is locked by tx")
                    || msg.contains("Unable to rollback against JDBC Connection"))) {
                return true;
            }
            for (Throwable suppressed : current.getSuppressed()) {
                if (isLockTimeoutOrConcurrencyError(suppressed)) {
                    return true;
                }
            }
            current = current.getCause();
        }
        return false;
    }
}
