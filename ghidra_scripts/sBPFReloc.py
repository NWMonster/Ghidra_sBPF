#Used to fix the relocation of syscalls. 
#It is recommended to run this before performing analysis.
#@category sBPF
#@runtime Jython
import struct

memory = currentProgram.getMemory()

dynsym = memory.getBlock(".dynsym")
dynstr = memory.getBlock(".dynstr")
reldyn = memory.getBlock(".rel.dyn")

address = currentProgram.getAddressFactory()

syscall_table = {
    'abort': 0xb6fc1a11,
    'sol_panic_': 0x686093bb,
    'sol_memcpy_': 0x717cc4a3,
    'sol_memmove_': 0x434371f8,
    'sol_memset_': 0x3770fb22,
    'sol_memcmp_': 0x5fdcde31,
    'sol_log_': 0x207559bd,
    'sol_log_64_': 0x5c2a3178,
    'sol_log_pubkey': 0x7ef088ca,
    'sol_log_compute_units_': 0x52ba5096,
    'sol_alloc_free_': 0x83f00e8f,
    'sol_invoke_signed_c': 0xa22b9c85,
    'sol_invoke_signed_rust': 0xd7449092,
    'sol_set_return_data': 0xa226d3eb,
    'sol_get_return_data': 0x5d2245e4,
    'sol_log_data': 0x7317b434,
    'sol_sha256': 0x11f49d86,
    'sol_keccak256': 0xd7793abb,
    'sol_secp256k1_recover': 0x17e40350,
    'sol_blake3': 0x174c5122,
    'sol_poseidon': 0xc4947c21,
    'sol_get_processed_sibling_instruction': 0xadb8efc8,
    'sol_get_stack_height': 0x85532d94,
    'sol_curve_validate_point': 0xaa2607ca,
    'sol_curve_group_op': 0xdd1c41a6,
    'sol_curve_multiscalar_mul': 0x60a40880,
    'sol_curve_pairing_map': 0xf111a47e,
    'sol_alt_bn128_group_op': 0xae0c318b,
    'sol_alt_bn128_compression': 0x334fd5ed,
    'sol_big_mod_exp': 0x780e4c15,
    'sol_remaining_compute_units': 0xedef5aee,
    'sol_create_program_address': 0x9377323c,
    'sol_try_find_program_address': 0x48504a38,
    'sol_get_sysvar': 0x13c1b505,
    'sol_get_epoch_stake': 0x5be92f4a,
    'sol_get_clock_sysvar': 0xd56b5fe9,
    'sol_get_epoch_schedule_sysvar': 0x23a29a61,
    'sol_get_last_restart_slot': 0x188a0031,
    'sol_get_epoch_rewards_sysvar': 0xfdba2b3b,
    'sol_get_fees_sysvar': 0x3b97b73c,
    'sol_get_rent_sysvar': 0xbf7188f6,
}

def getSymbols(dynsym, dynstr):
    strs = {}
    dynsym_data = dynsym.getData().readAllBytes()
    dynstr_string = dynstr.getData().readAllBytes().tostring()

    parts = dynstr_string.split("\x00")

    offset = 0
    for i in range(len(parts)):
        strs[offset] = parts[i]
        offset += len(parts[i]) + 1
    
    symbols = []
    Elf64_Sym_SIZE = 24
    for i in range(len(dynsym_data) // Elf64_Sym_SIZE):
        offset = i * Elf64_Sym_SIZE
        sym = dynsym_data[offset: offset + Elf64_Sym_SIZE]
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack('<IBBHQQ', sym)
        symbols.append([strs[st_name], st_info, st_other, st_shndx, st_value, st_size])

    return symbols

def applyReloc(reldyn, symbols):
    global memory
    global syscall_table

    reldyn_data = reldyn.getData().readAllBytes()
    Elf64_Rel_SIZE = 16
    for i in range(len(reldyn_data) // Elf64_Rel_SIZE):
        offset = i * Elf64_Rel_SIZE
        rel = reldyn_data[offset: offset + Elf64_Rel_SIZE]
        r_offset, r_info, r_index = struct.unpack('<QII', rel)
        if symbols[r_index][1] == 0x10 and symbols[r_index][4] == 0 and symbols[r_index][5] == 0:
            if symbols[r_index][0] in syscall_table:
                print("%x %s %x" % (r_offset, symbols[r_index][0], syscall_table[symbols[r_index][0]]))
                syscall_addr = syscall_table[symbols[r_index][0]]
                addr = address.getAddress("%x" % (r_offset))
                inst = struct.pack('<II', 0x85, syscall_addr)
                memory.setBytes(addr, inst) # CALL Syscall

symbols = getSymbols(dynsym, dynstr)
applyReloc(reldyn, symbols)
