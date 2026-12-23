#pragma once
#include <windows.h>
#include <stdint.h>
#include "sigs.h"
#define glog(...) ((void)0)
extern uint32_t g_addr[S_COUNT];
extern char g_dir[MAX_PATH];
int iat_hook(HMODULE mod, const char *dll, const char *fn, void *nf, void **old);
uint8_t *read_file(const char *name, DWORD *n);
void say_bytes(const uint8_t *s, int x, int y);
#define W16(s) (*(volatile int16_t *)g_addr[s])
#define B8(s)  (*(volatile uint8_t *)g_addr[s])
#define P32(s) (*(uint8_t *volatile *)g_addr[s])
