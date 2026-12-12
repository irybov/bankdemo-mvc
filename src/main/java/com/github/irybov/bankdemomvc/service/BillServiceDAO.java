package com.github.irybov.bankdemomvc.service;

import java.math.BigDecimal;
import java.util.List;
import java.util.stream.Collectors;

import javax.persistence.EntityNotFoundException;

import org.modelmapper.ModelMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import com.github.irybov.bankdemomvc.controller.dto.BillResponse;
import com.github.irybov.bankdemomvc.dao.BillDAO;
import com.github.irybov.bankdemomvc.dao.OperationDAO;
import com.github.irybov.bankdemomvc.entity.Bill;
import com.github.irybov.bankdemomvc.entity.Operation;
import com.github.irybov.bankdemomvc.exception.PaymentException;
import com.github.irybov.bankdemomvc.util.OperationEvent;

@Service
@Transactional(rollbackFor = PaymentException.class)
public class BillServiceDAO implements BillService {

	@Autowired
	private ModelMapper modelMapper;
	@Autowired
	private BillDAO billDAO;
	@Autowired
	private ApplicationEventPublisher publisher;

	@Transactional(propagation = Propagation.MANDATORY)
	public void saveBill(Bill bill) {
		billDAO.saveBill(bill);
	}

	@Transactional(propagation = Propagation.MANDATORY)
	void updateBill(Bill bill) {
		billDAO.updateBill(bill);
	}

	public void deleteBill(int id) {
		billDAO.deleteBill(id);
	}

	@Transactional(readOnly = true)
	public BillResponse getBillDTO(int id) throws EntityNotFoundException {
		Bill bill = billDAO.getBill(id);
		if (bill == null) {
			throw new EntityNotFoundException("Target bill with id: " + id + " not found");
		}
		return modelMapper.map(bill, BillResponse.class);
	}

	Bill getBill(int id) throws EntityNotFoundException {
		Bill bill = billDAO.getBillForUpdate(id);
		if (bill == null) {
			throw new EntityNotFoundException("Target bill with id: " + id + " not found");
		}
		return bill;
	}

	public void deposit(Operation operation) throws PaymentException {
		BigDecimal amount = BillRules.requirePositiveAmount(operation.getAmount());
		int id = BillRules.requireBillId(operation.getRecipient(), "recipient");

		Bill bill = getBill(id);
		BillRules.requireActive(bill);
		BillRules.requireCurrency(bill, operation.getCurrency());

		bill.setBalance(bill.getBalance().add(amount));
		updateBill(bill);
		publisher.publishEvent(new OperationEvent(this, operation));
	}

	public void withdraw(Operation operation) throws PaymentException {
		BigDecimal amount = BillRules.requirePositiveAmount(operation.getAmount());
		int id = BillRules.requireBillId(operation.getSender(), "sender");

		Bill bill = getBill(id);
		BillRules.requireActive(bill);
		BillRules.requireCurrency(bill, operation.getCurrency());
		BillRules.requireEnoughFunds(bill, amount);

		bill.setBalance(bill.getBalance().subtract(amount));
		updateBill(bill);
		publisher.publishEvent(new OperationEvent(this, operation));
	}

	public void transfer(Operation operation) throws PaymentException {
		BigDecimal amount = BillRules.requirePositiveAmount(operation.getAmount());
		int from = BillRules.requireBillId(operation.getSender(), "sender");
		int to = BillRules.requireBillId(operation.getRecipient(), "recipient");
		BillRules.requireDifferentBills(from, to);

		Bill first = getBill(Math.min(from, to));
		Bill second = getBill(Math.max(from, to));
		Bill sender = (from < to) ? first : second;
		Bill target = (from < to) ? second : first;

		BillRules.requireActive(sender);
		BillRules.requireActive(target);
		BillRules.requireCurrency(sender, operation.getCurrency());
		BillRules.requireCurrency(target, sender.getCurrency());
		BillRules.requireEnoughFunds(sender, amount);

		target.setBalance(target.getBalance().add(amount));
		sender.setBalance(sender.getBalance().subtract(amount));
		updateBill(target);
		updateBill(sender);
		publisher.publishEvent(new OperationEvent(this, operation));
	}

	public void external(Operation operation) throws PaymentException {
		BigDecimal amount = BillRules.requirePositiveAmount(operation.getAmount());
		int to = BillRules.requireBillId(operation.getRecipient(), "recipient");

		Bill target = getBill(to);
		BillRules.requireActive(target);
		BillRules.requireCurrency(target, operation.getCurrency());

		target.setBalance(target.getBalance().add(amount));
		updateBill(target);
		publisher.publishEvent(new OperationEvent(this, operation));
	}

	public void outward(Operation operation) throws PaymentException {
		BigDecimal amount = BillRules.requirePositiveAmount(operation.getAmount());
		int from = BillRules.requireBillId(operation.getSender(), "sender");

		Bill sender = getBill(from);
		BillRules.requireActive(sender);
		BillRules.requireCurrency(sender, operation.getCurrency());
		BillRules.requireEnoughFunds(sender, amount);

		sender.setBalance(sender.getBalance().subtract(amount));
		updateBill(sender);
		publisher.publishEvent(new OperationEvent(this, operation));
	}

	public boolean changeStatus(int id) {
		Bill bill = getBill(id);
		bill.setActive(!bill.isActive());
		updateBill(bill);
		return bill.isActive();
	}

	@Transactional(readOnly = true)
	public List<BillResponse> getAll(int id) {
		List<Bill> bills = billDAO.getByOwner(id);
		return bills.stream()
				.map(source -> modelMapper.map(source, BillResponse.class))
				.collect(Collectors.toList());
	}
}
