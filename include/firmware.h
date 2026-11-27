#ifndef FIRMWARE_H
#define FIRMWARE_H

#include <stddef.h>
#include <stdint.h>

// Room kept after the initrd for the archive of dumped files.
#define INITRD_FIRMWARE_RESERVE (8u << 20)

int dump_device_firmwares(const char *boot_file_path);
size_t append_dumps_to_initrd(const char *boot_file_path, uint8_t *initrd,
                              size_t initrd_size, size_t capacity);

#endif
