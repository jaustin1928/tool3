# Binary Semantic Mutation Engine

WARNING: THIS IS A PoC RESEARCH PROJECT, DO NOT RUN ON ANY PROD ENVIRONMENTS


## About
This tool is designed to transform an ELF binary by swapping out opcodes and operands with functional equivelents of the same size. This can be a useful component for creating adversrial examples of malware. 

## Mutation Rules
The engine currently implements four primary semantic substitution rules:
1. **Zeroing Registers**: `XOR reg, reg` $\rightarrow$ `SUB reg, reg`
2. **Evaluation**: `TEST reg, reg` $\rightarrow$ `OR reg, reg`
3. **Null Comparisons**: `CMP reg, 0` $\rightarrow$ `TEST reg, reg`
4. **Commutative Swaps**: `XCHG regA, regB` $\rightarrow$ `XCHG regB, regA`

## Installation
This project was created on kali and meant to be used on Linux machines.

```bash
# To make life hopefully simpler, there is an install script to install depencies and the virtual environment
git clone https://github.com/jaustin1928/tool3
cd ./tool3
chmod +x ./install.sh
./install.sh
```

## Usage
```bash
usage: semantic_swap.py [-h] [--dry-run] input_binary output_binary

Binary Semantic Mutation Engine

positional arguments:
  input_binary   Path to input ELF binary
  output_binary  Path to write mutated binary

options:
  -h, --help     show this help message and exit
  --dry-run      Analyze without writing changes
```

# Example Test
## Setup tool
```bash
./install.sh
source venv/bin/activate
python3 ./semantic_swap.py /bin/nc nc.patched
```
A mutation_log.csv will be created with the entire list of changes

## Verify Changes

```bash
objdump -d /bin/nc > original.asm
objdump -d  nc.patched > patched.asm

diff --color=always original.asm patched.asm | less -R
```