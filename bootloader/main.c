/* ARM Cortex-M Secure Bootloader vector-table handoff */
#include "verify.h"
#include <stdint.h>

#define SCB_VTOR_REG (*(volatile uint32_t *)0xE000ED08u)
#define APP_SLOT_BASE 0x08008000u
#define APP_SLOT_SIZE (224u * 1024u)
#define SRAM_BASE     0x20000000u
#define SRAM_END      0x20020000u

typedef void (*entry_fn)(void);

void boot_jump_to_application(uintptr_t app_vector_addr) {
    const uint32_t *vectors = (const uint32_t *)app_vector_addr;
    uint32_t initial_sp = vectors[0];
    uint32_t reset_handler = vectors[1];

    /* Sanity check aligned MSP inside SRAM, Thumb bit set, and entry inside app flash slot */
    uint32_t entry_addr = reset_handler & ~1u;
    if (initial_sp < SRAM_BASE || initial_sp > SRAM_END || (initial_sp & 3u) != 0u ||
        (reset_handler & 1u) == 0u ||
        entry_addr < APP_SLOT_BASE || entry_addr >= (APP_SLOT_BASE + APP_SLOT_SIZE)) {
        while (1) { /* Halt on invalid vector table */ }
    }

#if defined(__ARM_ARCH)
    __asm volatile ("cpsid i" ::: "memory");
    SCB_VTOR_REG = (uint32_t)app_vector_addr;
    __asm volatile (
        "dsb\n"
        "isb\n"
        "msr msp, %0\n"
        "cpsie i\n"
        "bx %1\n"
        :
        : "r"(initial_sp), "r"(reset_handler)
        : "memory"
    );
#else
    (void)vectors;
#endif
}
