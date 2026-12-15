#pragma once

/* Every public entry point of libastiautils is marked with this attribute;
 * the library itself is compiled with -fvisibility=hidden so only these
 * symbols end up in the dynamic symbol table. */
#if defined(__GNUC__)
#define ASTIA_UTILS_API __attribute__((visibility("default")))
#else
#define ASTIA_UTILS_API
#endif
