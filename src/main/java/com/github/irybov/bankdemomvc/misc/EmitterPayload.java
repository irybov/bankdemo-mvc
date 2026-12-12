package com.github.irybov.bankdemomvc.misc;

import java.math.BigDecimal;

import lombok.AllArgsConstructor;
import lombok.Getter;

@AllArgsConstructor
@Getter
public class EmitterPayload {

	private int id;
	private double income;
//	private final BigDecimal balance;
}
