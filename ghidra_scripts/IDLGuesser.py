#Automatically recovers the IDL information from closed-source Anchor-based Solana programs.
#The core algorithm is based on IDLGuesser
#https://github.com/sec3-service/IDLGuesser
#@category sBPF
#@runtime Jython

import os
import re
import hashlib
import struct
import json
from collections import OrderedDict
from array import array

from ghidra.pcode.exec import SleighProgramCompiler
from ghidra.program.model.symbol.RefType import COMPUTED_CALL, UNCONDITIONAL_CALL, CONDITIONAL_JUMP, UNCONDITIONAL_JUMP
from ghidra.pcode.exec.PcodeExecutorStatePiece.Reason import INSPECT
from ghidra.program.model.symbol.SourceType import USER_DEFINED

syscall_table = ['abort', 'sol_panic_', 'sol_memcpy_', 'sol_memmove_', 'sol_memset_', 'sol_memcmp_',\
				'sol_log_', 'sol_log_64_', 'sol_log_pubkey', 'sol_log_compute_units_', 'sol_alloc_free_',\
				'sol_invoke_signed_c', 'sol_invoke_signed_rust', 'sol_set_return_data', 'sol_get_return_data',\
				'sol_log_data', 'sol_sha256', 'sol_keccak256', 'sol_secp256k1_recover', 'sol_blake3',\
				'sol_poseidon', 'sol_get_processed_sibling_instruction', 'sol_get_stack_height',\
				'sol_curve_validate_point', 'sol_curve_group_op', 'sol_curve_multiscalar_mul',\
				'sol_curve_pairing_map', 'sol_alt_bn128_group_op', 'sol_alt_bn128_compression',\
				'sol_big_mod_exp', 'sol_remaining_compute_units', 'sol_create_program_address',\
				'sol_try_find_program_address', 'sol_get_sysvar', 'sol_get_epoch_stake',\
				'sol_get_clock_sysvar', 'sol_get_epoch_schedule_sysvar', 'sol_get_last_restart_slot',\
				'sol_get_epoch_rewards_sysvar', 'sol_get_fees_sysvar', 'sol_get_rent_sysvar']

address = currentProgram.getAddressFactory()
def get_string(addr, len):
	global address

	if type(addr) == long:
		addr = address.getAddress('%x' % addr)
	return getBytes(addr, len).tostring()

def to_snake_case(name):
    s1 = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', name)
    return s1.lower()

def is_anchor_program(memory):
	rodata = memory.getBlock(".rodata")
	if findBytes(rodata.start, "AnchorError occurred. Error Code: "):
		return True
	return False

def find_instruction_handlers(listing, reference, sol_log_addr):
	global memory

	BUILTIN_IXS = [
		"IdlCreateAccount",
		"IdlResizeAccount",
		"IdlCloseAccount",
		"IdlCreateBuffer",
		"IdlWrite",
		"IdlSetAuthority",
		"IdlSetBuffer",
	]
	instruction_handlers = []
	all_instruction_handlers = []
	log_refs = reference.getReferencesTo(sol_log_addr)
	for ref in log_refs:
		if ref.getReferenceType() != UNCONDITIONAL_CALL:
			continue
		func = getFunctionContaining(ref.fromAddress)
		code = listing.getCodeUnitAt(ref.fromAddress)
		p_mov = code.getPrevious()
		if p_mov.getMnemonicString() == 'MOV' and p_mov.getOpObjects(0)[0].getName() == 'R2':
			p_lddw = p_mov.getPrevious()
			if p_lddw.getMnemonicString() == 'LDDW' and p_lddw.getOpObjects(0)[0].getName() == 'R1':
				if not hasattr(p_mov.getInputObjects()[0], 'getUnsignedValue'):
					continue
				if not hasattr(p_lddw.getInputObjects()[0], 'getUnsignedValue'):
					continue
				s_len = p_mov.getInputObjects()[0].getUnsignedValue()
				s_addr = p_lddw.getInputObjects()[0].getUnsignedValue()
				log = get_string(s_addr, s_len)
				if not log.startswith('Instruction: '):
					continue
				handler_name = log[len('Instruction: '):]
				all_instruction_handlers.append((to_snake_case(handler_name), func))
				if handler_name in BUILTIN_IXS:
					continue
				instruction_handlers.append((to_snake_case(handler_name), func))

	return instruction_handlers, all_instruction_handlers

def find_account_deserializer(listing, funcs):
	ACCOUNT_NOT_DESERIALIZE = 3003
	ACCOUNT_NOT_SIGNER = 3010

	# Find mov64 r2, 3003 AccountDidNotDeserialize
	ref_account_did_not_deserialize = []
	possible_signer_error = []
	for func in funcs:
		addres = func.getBody().getAddresses(True)
		for addr in addres:
			code = listing.getCodeUnitAt(addr)
			if not hasattr(code, 'getMnemonicString'):
				continue
			if code.getMnemonicString() == 'MOV':
				if code.getOpObjects(0)[0].getName()== 'R2':
					if not hasattr(code.getInputObjects()[0], 'getUnsignedValue'):
						continue
					if code.getInputObjects()[0].getUnsignedValue() == ACCOUNT_NOT_DESERIALIZE:
						ref_account_did_not_deserialize.append(func)
					if code.getInputObjects()[0].getUnsignedValue() == ACCOUNT_NOT_SIGNER:
						possible_signer_error.append(func)

	# refFuncs = []
	deserializers = []
	all_deserializers = []
	for de_func in ref_account_did_not_deserialize:
		refFuncs = list(de_func.getCallingFunctions(monitor))
		for func in refFuncs:
			addres = func.getBody().getAddresses(True)
			for addr in addres:
				code = listing.getCodeUnitAt(addr)
				if not hasattr(code, 'getMnemonicString'):
					continue
				if code.getMnemonicString() == 'CALL':
					p_mov = code.getPrevious()
					if p_mov.getMnemonicString() == 'MOV' and p_mov.getOpObjects(0)[0].getName() == 'R5':
						p_lddw = p_mov.getPrevious()
						if p_lddw.getMnemonicString() == 'LDDW' and  p_lddw.getOpObjects(0)[0].getName() == 'R4':
							if not hasattr(p_mov.getInputObjects()[0], 'getUnsignedValue'):
								continue
							if not hasattr(p_lddw.getInputObjects()[0], 'getUnsignedValue'):
								continue
							s_len = p_mov.getInputObjects()[0].getUnsignedValue()
							s_addr = p_lddw.getInputObjects()[0].getUnsignedValue()
							account_name = get_string(s_addr, s_len)
							all_deserializers.append((account_name, de_func))
							if account_name != b'IdlAccount':
								deserializers.append((account_name, de_func))
	
	return deserializers, all_deserializers, possible_signer_error

def extract_ix_accounts(listing, instruction_handlers, signer_try_from_pc):
	global syscall_table
	
	CONSTRAINT_MUT = 2000
	CONSTRAINT_SIGNER = 2002
	CONSTRAINT_RENT_EXEMPT = 2005
	CONSTRAINT_SEEDS = 2006

	ACCOUNT_NOT_ENOUGH_KEYS = 3005

	instruction_infos = OrderedDict()
	for instruction, func in instruction_handlers:
		print("instruction: " + instruction)
		print("function @ " + func.toString())
		discriminator = hashlib.sha256("global:"+instruction).digest()[:8]
		instruction_infos[instruction] = OrderedDict()
		instruction_infos[instruction]['name'] = instruction
		instruction_infos[instruction]['discriminator'] = [ord(c) for c in discriminator]
		accounts = OrderedDict()
		for callee in func.getCalledFunctions(monitor):
			if callee.getName() in syscall_table:
				continue
			print("  callee: " + callee.toString())
			current_account = None
			for addr in callee.getBody().getAddresses(True):
				code = listing.getCodeUnitAt(addr)
				if not hasattr(code, "getFlowType"):
					continue
				if not hasattr(code, "getFlows"):
					continue
				if code.getFlowType() != UNCONDITIONAL_CALL:
					continue
				func = getFunctionAt(code.getFlows()[0])
				callfunc_name = func.getName()
				if callfunc_name in syscall_table:
					continue
				# print("    callsite: %s %s" % (addr, callfunc_name))
				codep = code.getPrevious()
				codepp = codep.getPrevious()
				# find anchor_lang::error::Error::with_account_name
				if codep.getMnemonicString() == 'MOV' and codep.getOpObjects(0)[0].getName() == 'R5' and\
						codepp.getMnemonicString() == 'LDDW' and  codepp.getOpObjects(0)[0].getName() == 'R4':
					if not hasattr(codep.getInputObjects()[0], 'getUnsignedValue'):
						continue
					if not hasattr(codepp.getInputObjects()[0], 'getUnsignedValue'):
						continue
					s_len = codep.getInputObjects()[0].getUnsignedValue()
					s_addr = codepp.getInputObjects()[0].getUnsignedValue()
					account_name = get_string(s_addr, s_len)
					print("     account: %s @ %x" % (account_name, addr.getOffset()))
					if account_name not in accounts:
						work_list = [codepp]
						trace = []
						is_signer = False
						while True:
							if work_list:
								cur_code = work_list.pop()
							else:
								break
							while True:
								if cur_code.getAddress() <= callee.entryPoint:
									break
								trace.append(cur_code)
								if hasattr(cur_code, "getFlows"):
									if cur_code.getFlowType() == UNCONDITIONAL_CALL:
										if getFunctionAt(cur_code.getFlows()[0]) == signer_try_from_pc:
											print('       Found signer @ %s' % cur_code.getAddress().toString())
											is_signer = True
											break
										if getFunctionAt(cur_code.getFlows()[0]).getName() == 'abort':
											break
									if cur_code.getFlowType() == CONDITIONAL_JUMP:
										new_flow = listing.getCodeUnitAt(cur_code.getFlows()[0])
										if new_flow not in trace:
											work_list.append(new_flow)
									if cur_code.getFlowType() == UNCONDITIONAL_JUMP:
										cur_refs = list(cur_code.getNext().getReferenceIteratorTo())
										for ref in cur_refs:
											new_flow = listing.getCodeUnitAt(ref.getFromAddress())
											if new_flow not in trace:
												work_list.append(new_flow)
										break
								cur_code = cur_code.getPrevious()

						accounts[account_name] = OrderedDict()
						accounts[account_name]['name'] = account_name
						if is_signer:
							accounts[account_name]['signer'] = is_signer
					current_account = account_name
				# find from ErrCode
				if codep.getMnemonicString() == 'MOV' and codep.getOpObjects(0)[0].getName() == 'R2':
					if not hasattr(codep.getInputObjects()[0], 'getUnsignedValue'):
						continue
					value = codep.getInputObjects()[0].getUnsignedValue()
					if value == ACCOUNT_NOT_ENOUGH_KEYS:
						continue
					if not current_account:
						continue
					if value == CONSTRAINT_MUT:
						print("       mut @ " + addr.toString())
						accounts[current_account]['writable'] = True
						continue
					if value == CONSTRAINT_SIGNER:
						print("       signer @ " + addr.toString())
						accounts[current_account]['signer'] = True
						continue
					if value == CONSTRAINT_RENT_EXEMPT:
						print("       init @ " + addr.toString())
						accounts.pop('INIT_PLACEHOLDER', None)
						continue
					if value == CONSTRAINT_SEEDS:
						print("       PDA @ " + addr.toString())
						continue
		if accounts:
			instruction_infos[instruction]['accounts']= accounts.values()
	return instruction_infos

def prepare_code(listing, func):
	global address

	func_end = None
	curr_end = 0
	for r in func.getBody().getAddressRanges():
		if r.maxAddress.offset > curr_end:
			func_end = r.maxAddress
	func_start = func.entryPoint
	emu_code = getBytes(func_start, func_end.getOffset() - func_start.getOffset())
	skip_points = []
	stop_points = []
	for offset in range(func_start.getOffset(), func_end.getOffset(), 8):
		addr = address.getAddress('%x' % offset)
		code = listing.getCodeUnitAt(addr)
		if not hasattr(code, 'getFlowType'):
			continue
		if code.getFlowType() == COMPUTED_CALL or code.getFlowType() == UNCONDITIONAL_CALL:
			if len(code.getFlows()) == 1 and code.getFlows()[0].getAddressSpace().toString() == 'syscall:':
				skip_points.append(offset)
			else:
				stop_points.append(offset)
	return (emu_code, skip_points, stop_points)

def dump_args(arg_gaps):
	field_i = 0
	args = []
	types = {1:'u8', 2:'u16', 4:'u32', 8:'u64', 16:'u128', 32:'pubkey'}
	i = None
	for j in sorted(arg_gaps):
		if not i:
			i = j
			continue
		if (j-i) in types:
			arg_dump = OrderedDict()
			arg_dump['name'] = 'field_%d' % field_i
			arg_dump['type'] = types[j-i]
			args.append(arg_dump)
		i = j
		field_i += 1
	return args

def extract_args(listing, language, func):
	global address

	MAX_LEN = 0x200
	arg_base   = 0xe0000000
	len_base   = 0xe0000008
	stack_base = 0xf0000000

	emu_code, skip_points, stop_points = prepare_code(listing, func)
	emulator = ghidra.pcode.emu.PcodeEmulator(language)
	thread = emulator.newThread()
	library = thread.getUseropLibrary()
	state = emulator.getSharedState()
	dyn = language.getDefaultSpace()
	codespace = dyn.getAddress(func.entryPoint.getOffset())
	state.setVar(dyn, codespace.getOffset(), len(emu_code), True, emu_code)
	len_space = dyn.getAddress(len_base)

	init_asm = "PC=0x%x:8;R10=0x%x:8;R5=0x%x:8;" % (func.entryPoint.getOffset(), stack_base, arg_base + 0x1000)
	init = SleighProgramCompiler.compileProgram(language, "init", init_asm, library)

	trace = 0
	old_traces = 0
	arg_gaps = []
	for i in range(MAX_LEN):
		if trace != old_traces:
			arg_gaps.append(i)
			old_traces = trace
		trace = 0
		len_bytes = struct.pack('<I', i)
		len_bytes = [ord(c) for c in len_bytes]
		state.setVar(dyn, len_space.getOffset(), 4, True, array('B', len_bytes))
		thread.getExecutor().execute(init, library)
		thread.overrideContextWithDefault()
		thread.reInitialize()
		mem_access = {}
		while True:
			pc = thread.getCounter()
			trace += pc.getOffset()
			pc_offset = pc.getOffset()
			if pc_offset in stop_points:
				break
			if pc_offset in skip_points:
				thread.skipInstruction()
				continue
			try:
				thread.stepInstruction(1)
			except:
				break
	return dump_args(arg_gaps)

def extract_by_emulator(listing, language, func, target_reg, target_offset, max_len):
	arg_base   = 0xe0000000
	len_base   = 0xe0000008
	stack_base = 0xf0000000

	emu_code, skip_points, stop_points = prepare_code(listing, func)
	emulator = ghidra.pcode.emu.PcodeEmulator(language)
	thread = emulator.newThread()
	library = thread.getUseropLibrary()
	state = emulator.getSharedState()
	dyn = language.getDefaultSpace()
	codespace = dyn.getAddress(func.entryPoint.getOffset())
	state.setVar(dyn, codespace.getOffset(), len(emu_code), True, emu_code)
	len_space = dyn.getAddress(len_base)

	init_asm = "PC=0x%x:8;R10=0x%x:8;%s=0x%x:8;" % \
				(func.entryPoint.getOffset(), stack_base, target_reg, arg_base + target_offset)
	init = SleighProgramCompiler.compileProgram(language, "init", init_asm, library)

	trace = 0
	old_traces = 0
	arg_gaps = []
	for i in range(max_len):
		if trace != old_traces:
			arg_gaps.append(i)
			old_traces = trace
		trace = 0
		len_bytes = struct.pack('<I', i)
		len_bytes = [ord(c) for c in len_bytes]
		state.setVar(dyn, len_space.getOffset(), 4, True, array('B', len_bytes))
		thread.getExecutor().execute(init, library)
		thread.overrideContextWithDefault()
		thread.reInitialize()
		mem_access = {}
		while True:
			pc = thread.getCounter()
			trace += pc.getOffset()
			pc_offset = pc.getOffset()
			if pc_offset in stop_points:
				break
			if pc_offset in skip_points:
				thread.skipInstruction()
				continue
			try:
				thread.stepInstruction(1)
			except:
				break
	return dump_args(arg_gaps)

def set_function_name(func, name):
	if func.getSymbol().getSource() == USER_DEFINED:
		return
	func.setName(name, USER_DEFINED)

def idl_guesser():
	language = currentProgram.getLanguage()

	memory = currentProgram.getMemory()
	sol_log_addr = memory.getBlock("sBPFSyscall_sol_log_").start

	listing = currentProgram.getListing()
	funcs = listing.getFunctions(True)

	reference = currentProgram.getReferenceManager()

	if not is_anchor_program(memory):
		print("[!] Program is not an anchor program")
		return None

	print("[+] find_instruction_handlers:")
	instruction_handlers, all_instruction_handlers = find_instruction_handlers(listing, reference, sol_log_addr)
	for instruction, func in all_instruction_handlers:
		print("[-] Found instruction_handler for " + instruction + " @ " + func.toString())
		set_function_name(func, instruction + "_handler")

	print("[+] find_account_deserializer:")
	deserializers, all_deserializers, possible_signer_error = find_account_deserializer(listing, funcs)
	for account_name, func in all_deserializers:
		print("[-] Found deserializer for " + account_name + " @ " + func.toString())
		set_function_name(func, account_name + "_deserializer")
	if len(possible_signer_error) != 1:
		print('[!] Find possible_signer_error Error!')
	else:
		set_function_name(possible_signer_error[0], "try_from")
		signer_refs = possible_signer_error[0].getCallingFunctions(monitor)
		for func in signer_refs:
			signer_try_from_pc = func
			break
		set_function_name(signer_try_from_pc, "try_accounts")
		print("[-] signer_try_from_pc: " + signer_try_from_pc.toString())

	print("[+] extract_ix_accounts:")
	instruction_infos = extract_ix_accounts(listing, instruction_handlers, signer_try_from_pc)

	max_len = 0x200
	print("[+] extract_args [ max_len = %x]" % max_len)
	for handler_name, func in instruction_handlers:
		print("[-] %s @ %s" % (handler_name, func.entryPoint.toString()))
		extract_args = extract_by_emulator(listing, language, func, 'R5', 0x1000, max_len)
		instruction_infos[handler_name]['args'] = extract_args

	print("[+] extract_types [ max_len = %x]" % max_len)
	types = []
	for deserializer_name, func in deserializers:
		print("[-] %s @ %s" % (deserializer_name, func.entryPoint.toString()))
		extract_types = extract_by_emulator(listing, language, func, 'R2', 0, max_len)
		etype = OrderedDict()
		etype['name'] = deserializer_name
		etype['type'] = OrderedDict()
		etype['type']['kind'] = 'struct'
		etype['type']['fields'] = extract_types
		types.append(etype)
	
	idl = OrderedDict()
	idl['instructions'] = instruction_infos.values()
	idl['types'] = types
	return idl

def save_idl(idl):
	save_path = askFile("Choose File Location", "Save").toString()
	if os.path.exists(save_path):
		ans = askYesNo("File Already Exists", "A file already exists with the name you " +
				"chose.\nDo you want to overwrite it?")
		if not ans:
			return
	dump = OrderedDict()
	dump['address'] = ''
	dump['metadata'] = OrderedDict()
	dump['metadata']['name'] = 'IDL'
	dump['metadata']['version'] = '1.0.0'
	dump['metadata']['spec'] = '0.1.0'
	dump['metadata']['description'] = ''
	dump['instructions'] = idl['instructions']
	dump['types'] = idl['types']
	with open(save_path, 'w') as f:
		json.dump(dump, f, indent=2)

idl = idl_guesser()
if idl:
	save_idl(idl)
