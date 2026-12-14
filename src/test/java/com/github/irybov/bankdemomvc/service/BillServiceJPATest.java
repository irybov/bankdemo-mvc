package com.github.irybov.bankdemomvc.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import javax.persistence.EntityNotFoundException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.modelmapper.ModelMapper;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.test.util.ReflectionTestUtils;

import com.github.irybov.bankdemomvc.controller.dto.BillResponse;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.entity.Bill;
import com.github.irybov.bankdemomvc.entity.Operation;
import com.github.irybov.bankdemomvc.exception.PaymentException;
import com.github.irybov.bankdemomvc.jpa.BillJPA;
import com.github.irybov.bankdemomvc.util.OperationEvent;

@ExtendWith(MockitoExtension.class)
class BillServiceJPATest {

	@Mock
	private BillJPA billJPA;
	@Mock
	private ModelMapper modelMapper;
	@Mock
	private ApplicationEventPublisher publisher;
	@InjectMocks
	private BillServiceJPA billService;

	private Account owner;
	private Bill bill;

	@BeforeEach
	void setUp() {
		owner = new Account("Admin", "Adminov", "0000000000", "adminov@greenmail.io",
				LocalDate.of(2001, 1, 1), "superadmin", true);
		bill = new Bill("SEA", true, owner);
		ReflectionTestUtils.setField(bill, "id", 1);
		bill.setBalance(BigDecimal.ZERO);
	}

	@Test
	void can_save_new_bill() {
		billService.saveBill(bill);
		verify(billJPA).saveAndFlush(bill);
	}

	@Test
	void can_update_new_bill() {
		billService.updateBill(bill);
		verify(billJPA).save(bill);
	}

	@Test
	void can_delete_new_bill() {
		billService.deleteBill(1);
		verify(billJPA).deleteById(1);
	}

	@Test
	void can_change_status() {
		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));

		boolean newStatus = billService.changeStatus(1);

		assertThat(newStatus).isFalse();
		verify(billJPA).findByIdForUpdate(1);
		verify(billJPA).save(bill);
	}

	@Test
	void can_get_billDTO() {
		BillResponse expectedDto = new BillResponse();
		when(billJPA.findById(1)).thenReturn(Optional.of(bill));
		when(modelMapper.map(bill, BillResponse.class)).thenReturn(expectedDto);

		BillResponse actual = billService.getBillDTO(1);

		assertThat(actual).isSameAs(expectedDto);
		verify(billJPA).findById(1);
	}

	@Test
	void can_get_all_bills() {
		BillResponse dto = new BillResponse();
		when(billJPA.findByOwnerId(10)).thenReturn(Collections.singletonList(bill));
		when(modelMapper.map(bill, BillResponse.class)).thenReturn(dto);

		List<BillResponse> result = billService.getAll(10);

		assertThat(result).containsExactly(dto);
		verify(billJPA).findByOwnerId(10);
	}

	@Test
	void can_get_bill_entity() {
		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));

		assertThat(billService.getBill(1)).isSameAs(bill);
		verify(billJPA).findByIdForUpdate(1);
	}

	@Test
	void catch_entity_not_found_exception() {
		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.empty());

		assertThatThrownBy(() -> billService.getBill(1))
				.isInstanceOf(EntityNotFoundException.class)
				.hasMessage("Target bill with id: 1 not found");
		verify(billJPA).findByIdForUpdate(1);
	}

	@Test
	void catch_amount_payment_exception() {
		Operation operation = Operation.builder()
				.sender(1)
				.recipient(2)
				.amount(0.00)
				.currency("SEA")
				.build();

		assertThatThrownBy(() -> billService.deposit(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Amount of money should be higher than zero");
		assertThatThrownBy(() -> billService.withdraw(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Amount of money should be higher than zero");
		assertThatThrownBy(() -> billService.transfer(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Amount of money should be higher than zero");
		assertThatThrownBy(() -> billService.external(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Amount of money should be higher than zero");
		assertThatThrownBy(() -> billService.outward(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Amount of money should be higher than zero");

		verify(billJPA, never()).findByIdForUpdate(anyInt());
	}

	@Test
	void catch_invalid_bill_id_exception() {
		Operation operation = Operation.builder()
				.sender(0)
				.recipient(0)
				.amount(10.00)
				.currency("SEA")
				.build();

		assertThatThrownBy(() -> billService.deposit(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Invalid recipient bill id");
		assertThatThrownBy(() -> billService.withdraw(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Invalid sender bill id");
	}

	@ParameterizedTest
	@CsvSource({"0.01", "0.02", "0.03"})
	void can_deposit_money(double amount) {
		Operation operation = Operation.builder()
				.recipient(1)
				.amount(amount)
				.currency("SEA")
				.build();

		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));

		billService.deposit(operation);

		assertThat(bill.getBalance()).isEqualByComparingTo(BigDecimal.valueOf(amount));
		verify(billJPA).findByIdForUpdate(1);
		verify(billJPA).save(bill);
		verify(publisher).publishEvent(any(OperationEvent.class));
	}

	@Test
	void withdraw_not_enough_money() {
		Operation operation = Operation.builder()
				.sender(1)
				.amount(0.05)
				.currency("SEA")
				.build();

		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));

		assertThatThrownBy(() -> billService.withdraw(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Not enough money on bill 1");
		verify(billJPA).findByIdForUpdate(1);
		verify(publisher, never()).publishEvent(any());
	}

	@Test
	void transfer_not_enough_money() {
		Operation operation = Operation.builder()
				.sender(1)
				.recipient(2)
				.amount(0.05)
				.currency("SEA")
				.build();

		Bill target = new Bill("SEA", true, owner);
		ReflectionTestUtils.setField(target, "id", 2);

		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));
		when(billJPA.findByIdForUpdate(2)).thenReturn(Optional.of(target));

		assertThatThrownBy(() -> billService.transfer(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Not enough money on bill 1");
		verify(billJPA).findByIdForUpdate(1);
		verify(billJPA).findByIdForUpdate(2);
		verify(publisher, never()).publishEvent(any());
	}

	@Test
	void can_withdraw_money() {
		Operation operation = Operation.builder()
				.sender(1)
				.amount(0.50)
				.currency("SEA")
				.build();

		bill.setBalance(new BigDecimal("1.00"));
		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));

		billService.withdraw(operation);

		assertThat(bill.getBalance()).isEqualByComparingTo("0.50");
		verify(billJPA).findByIdForUpdate(1);
		verify(billJPA).save(bill);
		verify(publisher).publishEvent(any(OperationEvent.class));
	}

	@Test
	void transfer_source_matches_target() {
		Operation operation = Operation.builder()
				.sender(1)
				.recipient(1)
				.amount(0.01)
				.currency("SEA")
				.build();

		assertThatThrownBy(() -> billService.transfer(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Source and target bills should not be the same");
		verify(billJPA, never()).findByIdForUpdate(anyInt());
	}

	@Test
	void transfer_wrong_currency_type() {
		Operation operation = Operation.builder()
				.sender(1)
				.recipient(2)
				.amount(0.01)
				.currency("SEA")
				.build();

		bill.setBalance(new BigDecimal("1.00"));
		Bill target = new Bill("XXX", true, owner);
		ReflectionTestUtils.setField(target, "id", 2);

		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));
		when(billJPA.findByIdForUpdate(2)).thenReturn(Optional.of(target));

		assertThatThrownBy(() -> billService.transfer(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Wrong currency type of the bill 2");
		verify(billJPA, times(2)).findByIdForUpdate(anyInt());
		verify(publisher, never()).publishEvent(any());
	}

	@Test
	void transfer_inactive_bill_throws_exception() {
		Operation operation = Operation.builder()
				.sender(1)
				.recipient(2)
				.amount(0.01)
				.currency("SEA")
				.build();

		bill.setBalance(new BigDecimal("1.00"));
		Bill target = new Bill("SEA", false, owner);
		ReflectionTestUtils.setField(target, "id", 2);

		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));
		when(billJPA.findByIdForUpdate(2)).thenReturn(Optional.of(target));

		assertThatThrownBy(() -> billService.transfer(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Bill 2 is not active");
	}

	@Test
	void can_transfer_money() {
		Operation operation = Operation.builder()
				.sender(1)
				.recipient(2)
				.amount(0.01)
				.currency("SEA")
				.build();

		bill.setBalance(new BigDecimal("1.00"));
		Bill target = new Bill("SEA", true, owner);
		ReflectionTestUtils.setField(target, "id", 2);
		target.setBalance(BigDecimal.ZERO);

		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));
		when(billJPA.findByIdForUpdate(2)).thenReturn(Optional.of(target));

		billService.transfer(operation);

		assertThat(bill.getBalance()).isEqualByComparingTo("0.99");
		assertThat(target.getBalance()).isEqualByComparingTo("0.01");
		verify(billJPA, times(2)).findByIdForUpdate(anyInt());
		verify(billJPA).save(eq(bill));
		verify(billJPA).save(eq(target));
		verify(publisher).publishEvent(any(OperationEvent.class));
	}

	@Test
	void can_process_external_and_outward() {
		Operation externalOp = Operation.builder()
				.recipient(1)
				.amount(5.00)
				.currency("SEA")
				.build();
		Operation outwardOp = Operation.builder()
				.sender(1)
				.amount(2.00)
				.currency("SEA")
				.build();

		when(billJPA.findByIdForUpdate(1)).thenReturn(Optional.of(bill));

		billService.external(externalOp);
		assertThat(bill.getBalance()).isEqualByComparingTo("5.00");

		billService.outward(outwardOp);
		assertThat(bill.getBalance()).isEqualByComparingTo("3.00");

		verify(publisher, times(2)).publishEvent(any(OperationEvent.class));
	}
}
