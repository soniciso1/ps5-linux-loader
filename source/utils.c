#include "utils.h"
#include "linux.h"
#include "offsets.h"
#include <stdio.h>
#include <sys/cpuset.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/stat.h>

/* Global Variables */
offset_list env_offset;
uint64_t ktext;
uint64_t kdata;
uint64_t dmap;
uint64_t cr3;
uint32_t fw;
struct linux_info linux_i;

#define UART_TX_PA   0xC1010104ULL
#define UART_BSY_PA  0xC101010CULL
#define UART_CTRL_PA 0xC1010108ULL
#define UART_BR_PA   0xC1010110ULL
/* Titania/Salina bring-up block (matches FreeBSD tpcie_attach + uart_solo) */
#define UART_FUNC0_PA 0xC1140100ULL
#define UART_FUNC1_PA 0xC1140104ULL
#define UART_EXT1_PA  0xC1141000ULL
#define UART_EXT2_PA  0xC1142000ULL
#define UART_EXT3_PA  0xC1143000ULL
#define UART_EXT4_PA  0xC1144000ULL
#define UART_GATE_PA  0xC0115110ULL

/* Bring UART TX up exactly like the working 9.50/13.60 uart_solo payload:
 * set the write-only gate bit 9 and zero the kernel override byte.  Do NOT
 * touch the clock extensions, CTRL or BR here - the 9.50 S3 log proves they
 * are already correct and survive rest/wake.  Writing 0xC1144000 was the
 * regression that turned GameOS output into NUL/0x80 garbage. */
void uart_init_solo(void) {
  if (!dmap)
    return;

  kwrite32(dmap + UART_GATE_PA, 0x200);
  /* The override cell is a FILL character, not an enable flag. Stock Viola
   * value is 0x20 (space); zeroing it turns every padded byte into NUL,
   * which is what produced the NUL-interleaved GameOS log. Restore stock. */
  if (env_offset.KERNEL_UART_OVERRIDE)
    kwrite8(ktext + env_offset.KERNEL_UART_OVERRIDE, 0);
}

void uart_putc(uint8_t c) {
  if (!dmap)
    return;
  /* dmap is a kernel directmap VA: this runs in gameOS userland, so all MMIO
   * access must go through the kernel copyout/copyin hooks. A direct deref
   * here faults the loader. 0x20 = TX ready (THRE), same as the shellcode
   * putc_uart. Poll is syscall-backed, so keep it bounded. */
  for (int i = 0; i < 20000; i++) {
    if (kread32(dmap + UART_BSY_PA) & 0x20)
      break;
  }
  kwrite32(dmap + UART_TX_PA, (uint32_t)c & 0xFF);
}

void uart_puts(const char *s) {
  if (!dmap)
    return;
  for (int i = 0; s[i] && i < 2048; i++)
    uart_putc((uint8_t)s[i]);
}

int setup_env(void) {
  notify("Welcome to ps5-linux-loader. We'll defeat HV and prepare the system "
         "to boot Linux on sleep resume.\n");
  if (set_offsets())
    return -1;
  if (init_global_vars())
    return -1;
  return 0;
}

int set_offsets(void) {
  fw = (kernel_get_fw_version() >> 0x10) & 0xFFFF;
  if (fw == 0)
    return -1;
  switch (fw) {
  case 0x0300:
    env_offset = off_0300;
    break;
  case 0x0310:
    env_offset = off_0310;
    break;
  case 0x0320:
    env_offset = off_0320;
    break;
  case 0x0321:
    env_offset = off_0321;
    break;
  case 0x0400:
    env_offset = off_0400;
    break;
  case 0x0402:
    env_offset = off_0402;
    break;
  case 0x0403:
    env_offset = off_0403;
    break;
  case 0x0450:
    env_offset = off_0450;
    break;
  case 0x0451:
    env_offset = off_0451;
    break;
  case 0x0500:
    env_offset = off_0500;
    break;
  case 0x0502:
    env_offset = off_0502;
    break;
  case 0x0510:
    env_offset = off_0510;
    break;
  case 0x0550:
    env_offset = off_0550;
    break;
  case 0x0600:
    env_offset = off_0600;
    break;
  case 0x0602:
    env_offset = off_0602;
    break;
  case 0x0650:
    env_offset = off_0650;
    break;
  case 0x0700:
    env_offset = off_0700;
    break;
  case 0x0701:
    env_offset = off_0701;
    break;
  case 0x0720:
    env_offset = off_0720;
    break;
  case 0x0740:
    env_offset = off_0740;
    break;
  case 0x0760:
    env_offset = off_0760;
    break;
  case 0x0761:
    env_offset = off_0761;
    break;
  case 0x1100:
    if (kernel_get_fw_version() != 0x11000043U) {
      notify("Only the retail 11.00 build (0x11000043) is supported\n");
      return -1;
    }
    env_offset = off_1100;
    break;
  case 0x1120:
    if (kernel_get_fw_version() != 0x11200005U) {
      notify("Only the retail 11.20 build (0x11200005) is supported\n");
      return -1;
    }
    env_offset = off_1120;
    break;
  case 0x1140:
    if (kernel_get_fw_version() != 0x11400005U) {
      notify("Only the retail 11.40 build (0x11400005) is supported\n");
      return -1;
    }
    env_offset = off_1140;
    break;
  case 0x1160:
    if (kernel_get_fw_version() != 0x11600005U) {
      notify("Only the retail 11.60 build (0x11600005) is supported\n");
      return -1;
    }
    env_offset = off_1160;
    break;
  case 0x0800:
    if (kernel_get_fw_version() != 0x08000044U) {
      notify("Only the retail 8.00 build (0x08000044) is supported\n");
      return -1;
    }
    env_offset = off_0800;
    break;
  case 0x0820:
    if (kernel_get_fw_version() != 0x08200006U) {
      notify("Only the retail 8.20 build (0x08200006) is supported\n");
      return -1;
    }
    env_offset = off_0820;
    break;
  case 0x0840:
    if (kernel_get_fw_version() != 0x08400005U) {
      notify("Only the retail 8.40 build (0x08400005) is supported\n");
      return -1;
    }
    env_offset = off_0840;
    break;
  case 0x0860:
    if (kernel_get_fw_version() != 0x08600004U) {
      notify("Only the retail 8.60 build (0x08600004) is supported\n");
      return -1;
    }
    env_offset = off_0860;
    break;
  case 0x0900:
    if (kernel_get_fw_version() != 0x09000045U) {
      notify("Only the retail 9.00 build (0x09000045) is supported\n");
      return -1;
    }
    env_offset = off_0900;
    break;
  case 0x0920:
    if (kernel_get_fw_version() != 0x09200005U) {
      notify("Only the retail 9.20 build (0x09200005) is supported\n");
      return -1;
    }
    env_offset = off_0920;
    break;
  case 0x0940:
    if (kernel_get_fw_version() != 0x09400008U) {
      notify("Only the retail 9.40 build (0x09400008) is supported\n");
      return -1;
    }
    env_offset = off_0940;
    break;
  case 0x0960:
    if (kernel_get_fw_version() != 0x09600004U) {
      notify("Only the retail 9.60 build (0x09600004) is supported\n");
      return -1;
    }
    env_offset = off_0960;
    break;
  case 0x1000:
    if (kernel_get_fw_version() != 0x10000046U) {
      notify("Only the retail 10.00 build (0x10000046) is supported\n");
      return -1;
    }
    env_offset = off_1000;
    break;
  case 0x1001:
    if (kernel_get_fw_version() != 0x10010000U) {
      notify("Only the retail 10.01 build (0x10010000) is supported\n");
      return -1;
    }
    env_offset = off_1001;
    break;
  case 0x1020:
    if (kernel_get_fw_version() != 0x10200006U) {
      notify("Only the retail 10.20 build (0x10200006) is supported\n");
      return -1;
    }
    env_offset = off_1020;
    break;
  case 0x1040:
    if (kernel_get_fw_version() != 0x10400007U) {
      notify("Only the retail 10.40 build (0x10400007) is supported\n");
      return -1;
    }
    env_offset = off_1040;
    break;
  case 0x1060:
    if (kernel_get_fw_version() != 0x10600006U) {
      notify("Only the retail 10.60 build (0x10600006) is supported\n");
      return -1;
    }
    env_offset = off_1060;
    break;
  case 0x1200:
    if (kernel_get_fw_version() != 0x12000043U) {
      notify("Only the retail 12.00 build (0x12000043) is supported\n");
      return -1;
    }
    env_offset = off_1200;
    break;
  case 0x1202:
    if (kernel_get_fw_version() != 0x12020000U) {
      notify("Only the retail 12.02 build (0x12020000) is supported\n");
      return -1;
    }
    env_offset = off_1202;
    break;
  case 0x1220:
    if (kernel_get_fw_version() != 0x12200005U) {
      notify("Only the retail 12.20 build (0x12200005) is supported\n");
      return -1;
    }
    env_offset = off_1220;
    break;
  case 0x1240:
    if (kernel_get_fw_version() != 0x12400009U) {
      notify("Only the retail 12.40 build (0x12400009) is supported\n");
      return -1;
    }
    env_offset = off_1240;
    break;
  case 0x1260:
    if (kernel_get_fw_version() != 0x12600006U) {
      notify("Only the retail 12.60 build (0x12600006) is supported\n");
      return -1;
    }
    env_offset = off_1270;
    break;
  case 0x1270:
    if (kernel_get_fw_version() != 0x12700001U) {
      notify("Only the retail 12.70 build (0x12700001) is supported\n");
      return -1;
    }
    env_offset = off_1270;
    break;
  case 0x1300:
    env_offset = off_1300;
    break;
  case 0x1320:
    env_offset = off_1320;
    break;
  case 0x1340:
    env_offset = off_1340;
    break;
  case 0x1342:
    env_offset = off_1342;
    break;
  case 0x1360:
    env_offset = off_1360;
    break;
  default:
    return -1;
  }
  return 0;
}

int init_global_vars(void) {
  ktext = KERNEL_ADDRESS_TEXT_BASE;
  kdata = KERNEL_ADDRESS_DATA_BASE;

  flat_pmap kernel_pmap;
  kread(getpmap(kernel_get_proc(0)), &kernel_pmap, sizeof(kernel_pmap));
  if (kernel_pmap.pm_pml4 == 0 || kernel_pmap.pm_cr3 == 0)
    return -1;

  cr3 = kernel_pmap.pm_cr3;
  dmap = kernel_pmap.pm_pml4 - kernel_pmap.pm_cr3;

  /* Bring UART up first (pinmux/clock/gate/CTRL) - before any TX. On 9.60
   * Viola the block is not guaranteed alive in gameOS. */
  uint32_t pre_stat = kread32(dmap + UART_BSY_PA);
  uint32_t pre_ctrl = kread32(dmap + UART_CTRL_PA);
  uint32_t pre_br = kread32(dmap + UART_BR_PA);
  notify("UART pre: STAT=%08X CTRL=%08X BR=%08X\n", pre_stat, pre_ctrl,
         pre_br);
  notify("UART clk pre: E3 10C=%08X 11C=%08X 120=%08X 12C=%08X E4 10C=%08X 120=%08X 12C=%08X\n",
         kread32(dmap + UART_EXT3_PA + 0x10C),
         kread32(dmap + UART_EXT3_PA + 0x11C),
         kread32(dmap + UART_EXT3_PA + 0x120),
         kread32(dmap + UART_EXT3_PA + 0x12C),
         kread32(dmap + UART_EXT4_PA + 0x10C),
         kread32(dmap + UART_EXT4_PA + 0x120),
         kread32(dmap + UART_EXT4_PA + 0x12C));
  uart_init_solo();

  /* Banner + STAT/CTRL readback for on-wire diagnostics */
  uint32_t stat = kread32(dmap + UART_BSY_PA);
  uint32_t ctrl = kread32(dmap + UART_CTRL_PA);
  uint32_t br = kread32(dmap + UART_BR_PA);
  notify("UART post: STAT=%08X CTRL=%08X BR=%08X\n", stat, ctrl, br);
  notify("UART clk post: E3 10C=%08X 11C=%08X 120=%08X 12C=%08X E4 10C=%08X 120=%08X 12C=%08X\n",
         kread32(dmap + UART_EXT3_PA + 0x10C),
         kread32(dmap + UART_EXT3_PA + 0x11C),
         kread32(dmap + UART_EXT3_PA + 0x120),
         kread32(dmap + UART_EXT3_PA + 0x12C),
         kread32(dmap + UART_EXT4_PA + 0x10C),
         kread32(dmap + UART_EXT4_PA + 0x120),
         kread32(dmap + UART_EXT4_PA + 0x12C));
  uart_puts("ps5-linux-loader UART up STAT=");
  const char hex[] = "0123456789ABCDEF";
  for (int shift = 28; shift >= 0; shift -= 4)
    uart_putc((uint8_t)hex[(stat >> shift) & 0xF]);
  uart_puts(" CTRL=");
  for (int shift = 28; shift >= 0; shift -= 4)
    uart_putc((uint8_t)hex[(ctrl >> shift) & 0xF]);
  uart_putc('\n');
  return 0;
}

uint64_t get_offset_va(uint64_t offset) { return ktext + offset; }

uint64_t get_pml4(uint64_t pmap) { return kread64(pmap + 0x20); }

uint64_t getpmap(uint64_t proc) {
  uint64_t vm = kread64(proc + KERNEL_OFFSET_PROC_P_VMSPACE);
  uint64_t vm_pmap = kread64(vm + env_offset.VMSPACE_VM_PMAP);
  return vm_pmap;
}

// for ring3
uint64_t vtophys_user(uint64_t va) {
  uintptr_t self_pmap = getpmap(kernel_get_proc(getpid()));
  uintptr_t self_pml4 = get_pml4(self_pmap);
  uint64_t pa = vtophys_custom(va, self_pml4 - dmap);
  return pa;
}

// for ring0
uint64_t vtophys(uint64_t va) { return vtophys_custom(va, cr3); }

// Source: PS5_kldload
uint64_t vtophys_custom(uint64_t va, uint64_t cr3_custom) {
  uint64_t table_phys = cr3_custom;

  for (int level = 0; level < 4; level++) {
    int shift = 39 - (level * 9);
    uint64_t idx = (va >> shift) & 0x1FF;
    uint64_t entry;

    kread(dmap + PAGE_PA(table_phys) + idx * 8, &entry, sizeof(entry));

    if (!PAGE_P(entry))
      return 0;

    if ((level == 1 || level == 2) && PAGE_PS(entry)) {
      uint64_t page_size = P_SIZE(level);
      return PAGE_PA(entry) | (va & (page_size - 1));
    }

    if (level == 3)
      return PAGE_PA(entry) | (va & 0xFFF);

    table_phys = PAGE_PA(entry);
  }
  return 0;
}

uint64_t pa_to_dmap(uint64_t pa) { return dmap + pa; }

// Set RW bit on all levels if needed and remove eXecute Only bit
void page_chain_set_rw(uint64_t va) {
  uint64_t table_phys = cr3;

  for (int level = 0; level < 4; level++) {
    int shift = 39 - (level * 9);
    uint64_t idx = (va >> shift) & 0x1FF;
    uint64_t entry_va = dmap + PAGE_PA(table_phys) + idx * 8;
    uint64_t entry;

    // Read Level X entry
    kread(entry_va, &entry, sizeof(entry));

    if (!PAGE_P(entry))
      return;

    uint8_t update = 0;
    // Set RW bit on this level
    if (!PAGE_RW(entry)) {
      PAGE_SET_RW(entry);
      update = 1;
    }
    // Unset XO on this level
    if (PAGE_XO(entry)) {
      PAGE_CLEAR_XO(entry);
      update = 1;
    }
    if (update) {
      kwrite(entry_va, &entry, sizeof(entry));
    }

    if (((level == 1 || level == 2) && PAGE_PS(entry)) || (level == 3)) {
      return;
    }

    table_phys = PAGE_PA(entry);
  }
  return;
}

// Remove Global bit on last level
uint64_t page_remove_global(uint64_t va) {
  uint64_t table_phys = cr3;

  for (int level = 0; level < 4; level++) {
    int shift = 39 - (level * 9);
    uint64_t idx = (va >> shift) & 0x1FF;
    uint64_t entry_va = dmap + PAGE_PA(table_phys) + idx * 8;
    uint64_t entry;

    // Read Level X entry
    kread(entry_va, &entry, sizeof(entry));

    if (!PAGE_P(entry))
      return 0;

    if ((level == 1 || level == 2) && PAGE_PS(entry)) {
      PAGE_CLEAR_G(entry);
      kwrite(entry_va, &entry, sizeof(entry));

      uint64_t page_size = P_SIZE(level);
      return PAGE_PA(entry) | (va & (page_size - 1));
    }

    if (level == 3) {
      PAGE_CLEAR_G(entry);
      kwrite(entry_va, &entry, sizeof(entry));

      return PAGE_PA(entry) | (va & 0xFFF);
    }

    table_phys = PAGE_PA(entry);
  }
  return 0;
}

int pin_to_core(int n) {
  uint64_t m[2] = {0};
  m[0] = (1 << n);
  return cpuset_setaffinity(3, 1, -1, 0x10, (const cpuset_t *)m);
}

int pin_to_first_available_core(void) {
  for (int i = 0; i < 16; i++)
    if (pin_to_core(i) == 0)
      return i;
  return -1;
}

void unpin(void) {
  uint64_t m[2] = {0xFFFF, 0};
  cpuset_setaffinity(3, 1, -1, 0x10, (const cpuset_t *)m);
}

void notify(const char *fmt, ...) {
  static char buffer[2048];
  va_list args;

  va_start(args, fmt);
  vsnprintf(buffer, sizeof(buffer), fmt, args);
  va_end(args);

  notify_internal((uint8_t *)buffer);
  printf("%s", buffer);
  fflush(stdout);
  uart_puts(buffer);
}

void notify_internal(uint8_t *msg) {
  struct {
    char pad[45];
    char msg[3075];
  } req;
  bzero(&req, sizeof(req));
  uint64_t len = strlen((const char *)msg) < (sizeof(req.msg) - 1)
                     ? strlen((const char *)msg)
                     : (sizeof(req.msg) - 1);
  memcpy(req.msg, msg, len);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

void enter_rest_mode(void) {
  void *event = NULL;
  sceKernelOpenEventFlag(&event, "SceSystemStateMgrStatus");
  sceKernelNotifySystemSuspendStart();
  sceKernelSetEventFlag(event, 0x400);
  sceKernelCloseEventFlag(&event);
}

// Kit type by EchoStretch
bool if_exists(const char *path) {
  struct stat st;
  return stat(path, &st) == 0;
}

bool sceKernelIsTestKit(void) {
  return if_exists("/system/priv/lib/libSceDeci5Ttyp.sprx");
}

bool sceKernelIsDevKit(void) {
  return if_exists("/system/priv/lib/libSceDeci5Dtracep.sprx");
}

enum kit_type get_kit_type(void) {
  if (sceKernelGetMainSocId() == 0x840fd0) {
    notify("PS5 Pro detected\n");
    return KIT_RETAIL_PRO;
  }
  if (sceKernelIsDevKit()) {
    notify("DevKit detected\n");
    return KIT_DEVKIT;
  }
  if (sceKernelIsTestKit()) {
    notify("TestKit detected\n");
    return KIT_TESTKIT;
  }
  notify("Retail console detected\n");
  return KIT_RETAIL;
}

uint64_t alloc_page(void) {
  void *page = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);

  // Fault it to force physical allocation
  *(uint8_t *)page = 0;

  return vtophys_user((uintptr_t)page);
}

void install_page(uintptr_t pml4, vm_offset_t va, vm_paddr_t pa, int bits) {
  uint64_t entry;

  uintptr_t pml4e = pml4 + pmap_pml4e_index(va) * 8;
  entry = kread64(pml4e);
  if (!PAGE_P(entry)) {
    uint64_t page = alloc_page();
    entry = page | PG_B_RW | PG_B_P | bits;
    kwrite64(pml4e, entry);
  }

  uintptr_t pdpe = pa_to_dmap(PAGE_PA(entry)) + pmap_pdpe_index(va) * 8;
  entry = kread64(pdpe);
  if (!(entry & PG_B_P)) {
    uint64_t page = alloc_page();
    entry = page | PG_B_RW | PG_B_P | bits;
    kwrite64(pdpe, entry);
  }

  uintptr_t pde = pa_to_dmap(PAGE_PA(entry)) + pmap_pde_index(va) * 8;
  entry = kread64(pde);
  if (!(entry & PG_B_P)) {
    uint64_t page = alloc_page();
    entry = page | PG_B_RW | PG_B_P | bits;
    kwrite64(pde, entry);
  }

  uintptr_t pte = pa_to_dmap(PAGE_PA(entry)) + pmap_pte_index(va) * 8;
  entry = pa | PG_B_RW | PG_B_P | bits;
  pte_store(pte, entry);
}

void pte_store(uintptr_t ptep, uint64_t pte) {
  static_assert((PAGE_SIZE % 0x1000) == 0,
                "PAGE_SIZE should be a multiple of 0x1000");

  for (uint64_t i = 0; i < (PAGE_SIZE / 0x1000); i++) {
    kwrite64(ptep + i * 8, pte + i * 0x1000);
  }
}

void install_page_syscore(vm_offset_t va, vm_paddr_t pa, int bits) {
  uintptr_t syscore_pmap = getpmap(kernel_get_proc(MINI_SYSCORE_PID));
  uintptr_t syscore_pml4 = kread64(syscore_pmap + 0x20);
  install_page(syscore_pml4, va, pa, bits);
}
