/* Application linker script: offset past 32 KiB bootloader + 108-byte image header */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x0800806C, LENGTH = 223K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}

SECTIONS
{
  .text :
  {
    KEEP(*(.isr_vector))
    *(.text*)
    *(.rodata*)
  } > FLASH
}
