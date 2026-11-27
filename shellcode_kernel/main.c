#include "main.h"
#include "boot_linux.h"
#if !defined(FW_13XX_PORT) && !defined(FW_1160)
#include "hv_defeat_0304.h"
#endif
#if defined(FW_1160)
#include "display_ops_1160.h"
#include "shellcode_kernel_args_validate.h"
#endif
#include "utils.h"
#include <stddef.h>

shellcode_kernel_args args = {0};

// We are being called instead of AcpiSetFirmwareWakingVector
__attribute__((section(".entry_point"))) uint32_t main(uint64_t add1,
                                                       uint64_t add2) {
  // We will do main checks on .text only with a reference to .data
  volatile shellcode_kernel_args *args_ptr =
      (volatile shellcode_kernel_args
           *)0x11AA11AA11AA11AA; // To be replaced with proper address in .kdata

  // "Hide" the pointer from the optimizer
  __asm__ volatile("" : "+r"(args_ptr));

  /*
   * Do NOT reprogram the UART here.
   *
   * wake_uart_early_init() rebuilds the whole clock tree (pinmux, EXT3/EXT4
   * dividers, gate, CTRL, BR). That is needed on 9.60, where the UART comes
   * back dead from rest. On 13.60 the UART is already alive and correct, and
   * rewriting its dividers and gate mid-wake kills the console output -- the
   * end user gets nothing on serial after the power button.
   *
   * The ELF that booted 13.60 cleanly had no such call. putc_uart() is bounded
   * and polls STAT with a timeout, so it is safe to write without the re-init:
   * if the UART were dead the byte is dropped, not a hang.
   */
  putc_uart(args_ptr->dmap_base, '2');

  // We don't have required information - Abort
  if ((args_ptr->fun_printf & 0xFFFF) == 0) {
    // Hang here instead of returning into the ROP chain (no return address
    // was pushed; a return would jump to garbage and kill the console).
    putc_uart(args_ptr->dmap_base, 'P');
    for (;;)
      ;
  }

#if defined(FW_13XX_PORT)
  if (args_ptr->fw_version < 0x1300 || args_ptr->fw_version >= 0x1400)
    return -1;
  activate_uart(args_ptr);
#elif defined(FW_1160)
  {
    int vrc = validate_shellcode_kernel_args_1160(args_ptr);
    if (vrc) {
      // 'X' + failure class letter: A=fw_version, B=core VAs canonical,
      // C=alignment, D=function VAs canonical, E=HV/linux PAs zero.
      putc_uart(args_ptr->dmap_base, 'X');
      putc_uart(args_ptr->dmap_base, (uint8_t)('A' + vrc - 1));
      for (;;)
        ;
    }
  }
  // 'U' = validation passed; activate_uart is next. If 'U' printed but the
  // stage digits of activate_uart stop, the faulting MMIO stage is known.
  putc_uart(args_ptr->dmap_base, 'U');
  activate_uart(args_ptr);
#else
  activate_uart(args_ptr);
  if ((0x0300 <= args_ptr->fw_version) && (args_ptr->fw_version < 0x0500)) {
    if (hv_defeat_0304(args_ptr))
      return -1;
  } else if ((0x0500 <= args_ptr->fw_version) &&
             (args_ptr->fw_version < 0x0800)) {
    // Already escaped.
  } else if (args_ptr->fw_version == 0x1060 ||
             args_ptr->fw_version == 0x1320 ||
             args_ptr->fw_version == 0x1360) {
    // Already escaped (HV defeated via HANDLER chain + VMMCALL before shellcode runs).
  } else {
    return 0;
  }
#endif

  // Now we can R/W on .text
  init_global_pointers(args_ptr);

  // Disable CFI to allow smp_rendezvous.
  *(uint8_t *)args_ptr->kernel_cfi_check = 0xC3;

  boot_linux();
#if defined(FW_1160)
  run_ps5_display_ops_1160();
#endif
  printf("Linux prepared OK\n");

  printf("Good Bye VM :)\n");
  smp_rendezvous(smp_no_rendevous_barrier, vmmcall_dummy,
                 smp_no_rendevous_barrier, NULL);

  printf("We shouldn't be here :(\n");
  return 0;
}
