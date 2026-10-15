/*
 * Linker script for the STM32F40xxG chip (1024K flash, 128K RAM).
 * Copied from the working mkm4 capture configuration.
 */

MEMORY
{
	rom (rx) : ORIGIN = 0x08000000, LENGTH = 1024K
	ram (rwx) : ORIGIN = 0x20000000, LENGTH = 112K
	ccm (rwx) : ORIGIN = 0x10000000, LENGTH = 64K
}

INCLUDE cortex-m-generic.ld
