# Ghidra sBPF Processor Module

## Ghidra Processor Module

### sBPF

A Ghidra processor module providing support for Solana eBPF.

This module is built on top of the `Ghidra eBPF Processor Module` and adds support for `SIMD-0173` and `SIMD-0174`.

### Installation

Copy the `sBPF` directory to the `/Ghidra/Processors/` directory to install the module.

---

## Ghidra Scripts for sBPF

### ghidra_scripts/sBPFReloc.py

Fixes relocation issues related to sBPF system calls.

> It is recommended to run this script before performing analysis.

---

### ghidra_scripts/IDLGuesser.py

Automatically recovers IDL information from closed-source Solana programs built with Anchor.

The core algorithm is based on `IDLGuesser`.

---

### Script Installation

Copy the scripts to the `~/ghidra_scripts` directory to complete the installation.

---

## Screenshots

![screenshot_language](screenshot_language.png)

![screenshot_listing](screenshot_listing.png)

![screenshot_idlguesser](screenshot_idlguesser.png)

---

## References
- [Ghidra eBPF Processor Module](https://github.com/NationalSecurityAgency/ghidra/tree/master/Ghidra/Processors/eBPF)
- [Radare2 sBPF plugin](https://github.com/radareorg/radare2/tree/master/libr/arch/p/sbpf_cs)
- [Firedancer](https://github.com/firedancer-io/firedancer)
- [IDLGuesser](https://github.com/sec3-service/IDLGuesser)
- [SIMD-0173: SBPF instruction encoding improvements](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0173-sbpf-instruction-encoding-improvements.md)
- [SIMD-0174: SBPF arithmetics improvements](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0174-sbpf-arithmetics-improvements.md)