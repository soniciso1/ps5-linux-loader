// This file is shared between main payload and the startup-AP payload
#ifndef BREAK_HV_PARAMS_H
#define BREAK_HV_PARAMS_H

// hv_defeat_1160 stores this in param[7] to select the 11.60 path.
#define AP_MODE_1160 0x313631312D504142ULL

// Parameter block at payload + 0xf00 (all qwords), filled by the loader's
// #DB carrier chain before the AP payload runs:
//   param[0] (+0xf00) MP_STARTUP_INIT_VECTOR      (kernel init callback)
//   param[1] (+0xf08) kernel DMAP base
//   param[2] (+0xf10) oracle/result page VA       (DATA_CAVE + 0x440)
//   param[3] (+0xf18) HV region base PA           (0x62800000 or EFI-derived
//                                                  Pro carveout, e.g.
//                                                  0x8e0000000)
//   param[4] (+0xf20) extended result stash VA    (DATA_CAVE + 0x3400)
//   param[5] (+0xf28) self-VMCB needle RIP        (payload VA in DMAP)
//   param[6] (+0xf30) self-VMCB needle CR3        (kernel CR3)
//   param[7] (+0xf38) mode (AP_MODE_1160)
//   param[8] (+0xf40) scan window low PA          (region+0x200000; 0 = default)
//   param[9] (+0xf48) scan window high PA         (region+0x1000000)
//   param[10](+0xf50) skip window low PA          (Pro HV image chunk
//                                                  region+0x800000; 0 = none)
//   param[11](+0xf58) skip window high PA         (region+0xa00000)
//
// The scan window must stay inside [region+0x200000, region+0x1000000),
// which is the range the 9.60 hypervisor itself validates VMCB PAs against
// (khv_startup_mp / the startup exit in hv_handle_exit). The skip window
// excludes the Pro HV image pages, which are NPT-protected until break_hv
// clears NP_ENABLE: reading them takes #NPF, the HV run loop returns -11
// ("Hypervisor is finished") and the console dies at wake.

#endif
