package com.github.irybov.bankdemomvc.util;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Objects;

import com.github.irybov.bankdemomvc.entity.Bill;
import com.github.irybov.bankdemomvc.exception.PaymentException;

public final class BillRules {

	private static final BigDecimal MIN_AMOUNT = new BigDecimal("0.01");

	private BillRules() {}

	public static BigDecimal requirePositiveAmount(Double rawAmount) {
		if (rawAmount == null || !Double.isFinite(rawAmount)) {
			throw new PaymentException("Amount must be a finite number");
		}
		BigDecimal exact = BigDecimal.valueOf(rawAmount);
		BigDecimal scaled = exact.setScale(2, RoundingMode.HALF_UP);
		if (exact.compareTo(scaled) != 0) {
			throw new PaymentException("Amount cannot have more than 2 decimal places");
		}
		if (scaled.compareTo(MIN_AMOUNT) < 0) {
			throw new PaymentException("Amount of money should be higher than zero");
		}
		return scaled;
	}

	public static int requireBillId(Integer id, String role) {
		if (id == null || id <= 0) {
			throw new PaymentException("Invalid " + role + " bill id");
		}
		return id;
	}

	public static void requireDifferentBills(int from, int to) {
		if (from == to) {
			throw new PaymentException("Source and target bills should not be the same");
		}
	}

	public static void requireActive(Bill bill) {
		if (!bill.isActive()) {
			throw new PaymentException("Bill " + bill.getId() + " is not active");
		}
	}

	public static void requireCurrency(Bill bill, String currency) {
		if (!Objects.equals(currency, bill.getCurrency())) {
			throw new PaymentException("Wrong currency type of the bill " + bill.getId());
		}
	}

	public static void requireEnoughFunds(Bill source, BigDecimal amount) {
		if (source.getBalance().compareTo(amount) < 0) {
			throw new PaymentException("Not enough money on bill " + source.getId());
		}
	}
}
