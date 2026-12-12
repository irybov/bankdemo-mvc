package com.github.irybov.bankdemomvc.controller.dto;

import javax.validation.constraints.DecimalMin;
import javax.validation.constraints.Digits;
import javax.validation.constraints.Max;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;
import javax.validation.constraints.Pattern;
import javax.validation.constraints.Positive;
import javax.validation.constraints.Size;

import com.fasterxml.jackson.annotation.JsonProperty;

import io.swagger.annotations.ApiModel;
import io.swagger.annotations.ApiModelProperty;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;

@ApiModel(description = "External payment data object")
@Getter
@AllArgsConstructor
@NoArgsConstructor
public class OperationRequest {

	@ApiModelProperty(value = "Sender's bill number", required = true, example = "999999999")
	@JsonProperty("sender")
	@NotNull(message = "Sender must not be null")
	@Max(value = 999_999_999, message = "Sender's bill number should be less than 10 digits length")
	@Positive(message = "Sender's bill number should be positive number")
	private Integer sender;

	@ApiModelProperty(value = "Recipient's bill number", required = true, example = "999999999")
	@JsonProperty("recipient")
	@NotNull(message = "Recipient must not be null")
	@Max(value = 999_999_999, message = "Recipient's bill number should be less than 10 digits length")
	@Positive(message = "Recipient's bill number should be positive")
	private Integer recipient;

	@ApiModelProperty(value = "Currency's standard name", required = true, example = "USD")
	@JsonProperty("currency")
	@NotBlank(message = "Currency must not be blank")
	@Pattern(regexp = "^[A-Z]{3}$", message = "Currency code should be 3 capital characters length")
	private String currency;

	@ApiModelProperty(value = "Amount of money", required = true, example = "9.99")
	@JsonProperty("amount")
	@NotNull(message = "Amount must not be null")
	@DecimalMin(value = "0.01", message = "Amount of money should be at least 0.01")
	@Digits(integer = 12, fraction = 2, message = "Amount must have up to 12 integer digits and 2 fraction digits")
	private Double amount;

	@ApiModelProperty(value = "Name of bank", required = true, example = "Demo")
	@JsonProperty("bank")
	@NotBlank(message = "Bank name must not be blank")
	@Size(max = 30, message = "Bank name must not exceed 30 characters")
	private String bank;
	
}
