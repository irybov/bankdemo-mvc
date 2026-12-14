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

import javax.persistence.EntityNotFoundException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.modelmapper.ModelMapper;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.test.util.ReflectionTestUtils;

import com.github.irybov.bankdemomvc.controller.dto.BillResponse;
import com.github.irybov.bankdemomvc.dao.BillDAO;
import com.github.irybov.bankdemomvc.entity.Account;
import com.github.irybov.bankdemomvc.entity.Bill;
import com.github.irybov.bankdemomvc.entity.Operation;
import com.github.irybov.bankdemomvc.exception.PaymentException;
import com.github.irybov.bankdemomvc.util.OperationEvent;

@ExtendWith(MockitoExtension.class)
class BillServiceDAOTest {

	@Mock
	private BillDAO billDAO;
	@Mock
	private ModelMapper modelMapper;
	@Mock
	private ApplicationEventPublisher publisher;
	@InjectMocks
	private BillServiceDAO billService;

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
		verify(billDAO).saveBill(bill);
	}

	@Test
	void can_update_new_bill() {
		billService.updateBill(bill);
		verify(billDAO).updateBill(bill);
	}

	@Test
	void can_delete_new_bill() {
		billService.deleteBill(1);
		verify(billDAO).deleteBill(1);
	}

	@Test
	void can_change_status() {
		when(billDAO.getBillForUpdate(1)).thenReturn(bill);

		boolean newStatus = billService.changeStatus(1);

		assertThat(newStatus).isFalse();
		verify(billDAO).getBillForUpdate(1);
		verify(billDAO).updateBill(bill);
	}

	@Test
	void can_get_billDTO() {
		BillResponse expectedDto = new BillResponse();
		when(billDAO.getBill(1)).thenReturn(bill);
		when(modelMapper.map(bill, BillResponse.class)).thenReturn(expectedDto);

		BillResponse actual = billService.getBillDTO(1);

		assertThat(actual).isSameAs(expectedDto);
		verify(billDAO).getBill(1);
	}

	@Test
	void get_billDTO_not_found_throws_exception() {
		when(billDAO.getBill(1)).thenReturn(null);

		assertThatThrownBy(() -> billService.getBillDTO(1))
				.isInstanceOf(EntityNotFoundException.class)
				.hasMessage("Target bill with id: 1 not found");
		verify(billDAO).getBill(1);
	}

	@Test
	void can_get_all_bills() {
		BillResponse dto = new BillResponse();
		when(billDAO.getByOwner(10)).thenReturn(Collections.singletonList(bill));
		when(modelMapper.map(bill, BillResponse.class)).thenReturn(dto);

		List<BillResponse> result = billService.getAll(10);

		assertThat(result).containsExactly(dto);
		verify(billDAO).getByOwner(10);
	}

	@Test
	void can_get_bill_entity() {
		when(billDAO.getBillForUpdate(1)).thenReturn(bill);

		assertThat(billService.getBill(1)).isSameAs(bill);
		verify(billDAO).getBillForUpdate(1);
	}

	@Test
	void catch_entity_not_found_exception() {
		when(billDAO.getBillForUpdate(1)).thenReturn(null);

		assertThatThrownBy(() -> billService.getBill(1))
				.isInstanceOf(EntityNotFoundException.class)
				.hasMessage("Target bill with id: 1 not found");
		verify(billDAO).getBillForUpdate(1);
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

		verify(billDAO, never()).getBillForUpdate(anyInt());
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

		when(billDAO.getBillForUpdate(1)).thenReturn(bill);

		billService.deposit(operation);

		assertThat(bill.getBalance()).isEqualByComparingTo(BigDecimal.valueOf(amount));
		verify(billDAO).getBillForUpdate(1);
		verify(billDAO).updateBill(bill);
		verify(publisher).publishEvent(any(OperationEvent.class));
	}

	@Test
	void withdraw_not_enough_money() {
		Operation operation = Operation.builder()
				.sender(1)
				.amount(0.05)
				.currency("SEA")
				.build();

		when(billDAO.getBillForUpdate(1)).thenReturn(bill);

		assertThatThrownBy(() -> billService.withdraw(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Not enough money on bill 1");
		verify(billDAO).getBillForUpdate(1);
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

		when(billDAO.getBillForUpdate(1)).thenReturn(bill);
		when(billDAO.getBillForUpdate(2)).thenReturn(target);

		assertThatThrownBy(() -> billService.transfer(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Not enough money on bill 1");
		verify(billDAO).getBillForUpdate(1);
		verify(billDAO).getBillForUpdate(2);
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
		when(billDAO.getBillForUpdate(1)).thenReturn(bill);

		billService.withdraw(operation);

		assertThat(bill.getBalance()).isEqualByComparingTo("0.50");
		verify(billDAO).getBillForUpdate(1);
		verify(billDAO).updateBill(bill);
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
		verify(billDAO, never()).getBillForUpdate(anyInt());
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

		when(billDAO.getBillForUpdate(1)).thenReturn(bill);
		when(billDAO.getBillForUpdate(2)).thenReturn(target);

		assertThatThrownBy(() -> billService.transfer(operation))
				.isInstanceOf(PaymentException.class)
				.hasMessage("Wrong currency type of the bill 2");
		verify(billDAO, times(2)).getBillForUpdate(anyInt());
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

		when(billDAO.getBillForUpdate(1)).thenReturn(bill);
		when(billDAO.getBillForUpdate(2)).thenReturn(target);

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

		when(billDAO.getBillForUpdate(1)).thenReturn(bill);
		when(billDAO.getBillForUpdate(2)).thenReturn(target);

		billService.transfer(operation);

		assertThat(bill.getBalance()).isEqualByComparingTo("0.99");
		assertThat(target.getBalance()).isEqualByComparingTo("0.01");
		verify(billDAO, times(2)).getBillForUpdate(anyInt());
		verify(billDAO).updateBill(eq(bill));
		verify(billDAO).updateBill(eq(target));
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

		when(billDAO.getBillForUpdate(1)).thenReturn(bill);

		billService.external(externalOp);
		assertThat(bill.getBalance()).isEqualByComparingTo("5.00");

		billService.outward(outwardOp);
		assertThat(bill.getBalance()).isEqualByComparingTo("3.00");

		verify(publisher, times(2)).publishEvent(any(OperationEvent.class));
	}
}
